using System.Text.Json;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.SigningProfiles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// Establishes ground truth for the signing-profile EKU round trip: the JSON wire name, the
/// persistence path, and what happens when the stored value is already corrupt.
/// </summary>
public class SigningProfileEkuRoundTripTests
{
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    /// <summary>
    /// Pins the wire name. System.Text.Json's camelCase policy lowercases only the leading
    /// character run of <c>AllowedEKUs</c>, so the JSON key is <c>allowedEKUs</c> — NOT
    /// <c>allowedEkus</c>. The admin UI read the latter and silently got undefined.
    /// </summary>
    [Fact]
    public void Dto_serializes_the_EKU_field_as_allowedEKUs()
    {
        var json = JsonSerializer.Serialize(
            new SigningProfileDto { AllowedEKUs = $"[\"{ServerAuthOid}\"]" },
            new JsonSerializerOptions(JsonSerializerDefaults.Web));

        Assert.Contains("\"allowedEKUs\"", json);
        Assert.DoesNotContain("\"allowedEkus\"", json);
    }

    /// <summary>
    /// The request DTO must bind that same key back. Web defaults are case-insensitive, so this
    /// also proves a client sending either casing is accepted.
    /// </summary>
    [Theory]
    [InlineData("allowedEKUs")]
    [InlineData("allowedEkus")]
    public void Update_request_binds_the_EKU_field(string wireName)
    {
        var body = $"{{\"name\":\"p\",\"{wireName}\":\"[\\\"{ServerAuthOid}\\\"]\"}}";

        var parsed = JsonSerializer.Deserialize<UpdateSigningProfileRequest>(
            body, new JsonSerializerOptions(JsonSerializerDefaults.Web));

        Assert.Equal($"[\"{ServerAuthOid}\"]", parsed!.AllowedEKUs);
    }

    /// <summary>
    /// The list and the single read name the CA a profile issues from, by the CA whose
    /// certificate the issuer is: its id, name and space. A profile with no issuer, one whose
    /// issuer is no CA's certificate and one whose CA is deleted name none.
    /// </summary>
    [Fact]
    public async Task A_profile_names_the_live_ca_its_issuer_belongs_to()
    {
        var dbName = $"sp-ca-{Guid.NewGuid():N}";
        var (space, liveCa, liveCert, goneCert) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var (ofLive, ofGone, ofNothing, unbound) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());

        using (var seed = InMemoryDbContextFactory.Create(dbName))
        {
            seed.CertificateAuthorities.AddRange(
                new CertificateAuthorityEntity { Id = liveCa, Name = "Issuing One", Label = "issuing-one", SpaceId = space, CertificateId = liveCert, Type = "Root", IsEnabled = true },
                new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Gone", Label = "gone", CertificateId = goneCert, Type = "Root", IsDeleted = true });
            seed.SigningProfiles.AddRange(
                new SigningProfileEntity { Id = ofLive, Name = "of-live", IssuerId = liveCert },
                new SigningProfileEntity { Id = ofGone, Name = "of-gone", IssuerId = goneCert },
                new SigningProfileEntity { Id = ofNothing, Name = "of-nothing", IssuerId = Guid.NewGuid() },
                new SigningProfileEntity { Id = unbound, Name = "unbound" });
            await seed.SaveChangesAsync();
        }

        using var read = InMemoryDbContextFactory.Create(dbName);
        var all = (await new SigningProfileService(read).GetAllAsync()).ToDictionary(p => p.Id);
        Assert.Equal(((Guid?)liveCa, "Issuing One", (Guid?)space), (all[ofLive].CaId, all[ofLive].CaName, all[ofLive].CaSpaceId));
        foreach (var id in new[] { ofGone, ofNothing, unbound })
        {
            Assert.Null(all[id].CaId);
            Assert.Null(all[id].CaName);
            Assert.Null(all[id].CaSpaceId);
        }

        var one = await new SigningProfileService(read).GetByIdAsync(ofLive);
        Assert.Equal(((Guid?)liveCa, "Issuing One", (Guid?)space), (one!.CaId, one.CaName, one.CaSpaceId));
        Assert.Null((await new SigningProfileService(read).GetByIdAsync(ofGone))!.CaId);
    }

    /// <summary>
    /// <c>caIsDefault</c>, which the request form starts on, is true only on the profiles of the
    /// default CA while it is enabled: not for another CA, a disabled default, a deleted default
    /// or a profile with no issuer.
    /// </summary>
    [Fact]
    public async Task Only_the_enabled_default_cas_profiles_say_their_ca_is_the_default()
    {
        var dbName = $"sp-default-{Guid.NewGuid():N}";
        var (defaultCert, otherCert, disabledCert, deletedCert) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var (ofDefault, ofOther, ofDisabled, ofDeleted, unbound) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());

        using (var seed = InMemoryDbContextFactory.Create(dbName))
        {
            seed.CertificateAuthorities.AddRange(
                new CertificateAuthorityEntity { Name = "Issuing", Label = "issuing", CertificateId = defaultCert, Type = "Intermediate", IsDefault = true, IsEnabled = true },
                new CertificateAuthorityEntity { Name = "Root", Label = "root", CertificateId = otherCert, Type = "Root", IsEnabled = true },
                new CertificateAuthorityEntity { Name = "Off", Label = "off", CertificateId = disabledCert, Type = "Root", IsDefault = true, IsEnabled = false },
                new CertificateAuthorityEntity { Name = "Gone", Label = "gone", CertificateId = deletedCert, Type = "Root", IsDefault = true, IsEnabled = true, IsDeleted = true });
            seed.SigningProfiles.AddRange(
                new SigningProfileEntity { Id = ofDefault, Name = "of-default", IssuerId = defaultCert },
                new SigningProfileEntity { Id = ofOther, Name = "of-other", IssuerId = otherCert },
                new SigningProfileEntity { Id = ofDisabled, Name = "of-disabled", IssuerId = disabledCert },
                new SigningProfileEntity { Id = ofDeleted, Name = "of-deleted", IssuerId = deletedCert },
                new SigningProfileEntity { Id = unbound, Name = "unbound" });
            await seed.SaveChangesAsync();
        }

        using var read = InMemoryDbContextFactory.Create(dbName);
        var all = (await new SigningProfileService(read).GetAllAsync()).ToDictionary(p => p.Id);
        Assert.True(all[ofDefault].CaIsDefault);
        foreach (var id in new[] { ofOther, ofDisabled, ofDeleted, unbound })
            Assert.False(all[id].CaIsDefault, all[id].Name);
        Assert.True((await new SigningProfileService(read).GetByIdAsync(ofDefault))!.CaIsDefault);
    }

    /// <summary>
    /// The rows say whether their CA is enabled itself and whether it issues, which the request
    /// form marks its CA list with: a CA beneath a disabled one is enabled and does not issue, and a
    /// profile with no CA says neither.
    /// </summary>
    [Fact]
    public async Task The_rows_say_whether_their_ca_is_enabled_and_whether_it_issues()
    {
        var dbName = $"sp-issuing-{Guid.NewGuid():N}";
        var (rootCert, childCert, liveCert, rootId) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        using (var seed = InMemoryDbContextFactory.Create(dbName))
        {
            seed.CertificateAuthorities.AddRange(
                new CertificateAuthorityEntity { Id = rootId, Name = "Off", Label = "off", CertificateId = rootCert, Type = "Root", IsEnabled = false },
                new CertificateAuthorityEntity { Name = "Beneath", Label = "beneath", CertificateId = childCert, Type = "Intermediate", ParentCaId = rootId, IsEnabled = true },
                new CertificateAuthorityEntity { Name = "Live", Label = "live", CertificateId = liveCert, Type = "Root", IsEnabled = true });
            seed.SigningProfiles.AddRange(
                new SigningProfileEntity { Name = "of-off", IssuerId = rootCert },
                new SigningProfileEntity { Name = "of-beneath", IssuerId = childCert },
                new SigningProfileEntity { Name = "of-live", IssuerId = liveCert },
                new SigningProfileEntity { Name = "unbound" });
            await seed.SaveChangesAsync();
        }

        using var read = InMemoryDbContextFactory.Create(dbName);
        var all = (await new SigningProfileService(read).GetAllAsync()).ToDictionary(p => p.Name, p => (p.CaIsEnabled, p.CaIssuing));
        Assert.Equal(((bool?)false, (bool?)false), all["of-off"]);
        Assert.Equal(((bool?)true, (bool?)false), all["of-beneath"]);
        Assert.Equal(((bool?)true, (bool?)true), all["of-live"]);
        Assert.Equal(((bool?)null, (bool?)null), all["unbound"]);
    }

    [Fact]
    public async Task UpdateAsync_persists_AllowedEKUs()
    {
        var dbName = $"eku-persist-{Guid.NewGuid():N}";
        var id = Guid.NewGuid();

        using (var seed = InMemoryDbContextFactory.Create(dbName))
        {
            seed.SigningProfiles.Add(new SigningProfileEntity { Id = id, Name = "sp", AllowedEKUs = "[]" });
            await seed.SaveChangesAsync();
        }

        using (var write = InMemoryDbContextFactory.Create(dbName))
        {
            await new SigningProfileService(write).UpdateAsync(id, new UpdateSigningProfileRequest
            {
                Name = "sp",
                AllowedEKUs = $"[\"{ServerAuthOid}\"]",
            });
        }

        // Read through a FRESH context: FindAsync would otherwise hand back the instance the
        // write context is still tracking, and the assertion would hold even if nothing was saved.
        using var read = InMemoryDbContextFactory.Create(dbName);
        var reloaded = await new SigningProfileService(read).GetByIdAsync(id);
        Assert.Equal($"[\"{ServerAuthOid}\"]", reloaded!.AllowedEKUs);
    }

    /// <summary>
    /// The write path now normalises, so a save repairs a value corrupted by the old parse bug
    /// rather than persisting it unchanged and compounding it on the next round trip.
    /// </summary>
    [Theory]
    // double-encoded: an array whose single element is itself an encoded array
    [InlineData("[\"[\\\"1.3.6.1.5.5.7.3.1\\\"]\"]")]
    // CSV fragments of a JSON array — exactly what the old .split(',') produced and then stored
    [InlineData("[\"[\\\"1.3.6.1.5.5.7.3.1\\\"\",\"\\\"1.3.6.1.5.5.7.3.1\\\"]\"]")]
    // plain comma-separated
    [InlineData("1.3.6.1.5.5.7.3.1")]
    public async Task UpdateAsync_repairs_a_corrupted_value(string stored)
    {
        var dbName = $"eku-repair-{Guid.NewGuid():N}";
        var id = Guid.NewGuid();

        using (var seed = InMemoryDbContextFactory.Create(dbName))
        {
            seed.SigningProfiles.Add(new SigningProfileEntity { Id = id, Name = "sp", AllowedEKUs = "[]" });
            await seed.SaveChangesAsync();
        }

        using (var write = InMemoryDbContextFactory.Create(dbName))
        {
            await new SigningProfileService(write).UpdateAsync(id,
                new UpdateSigningProfileRequest { Name = "sp", AllowedEKUs = stored });
        }

        using var read = InMemoryDbContextFactory.Create(dbName);
        var reloaded = await new SigningProfileService(read).GetByIdAsync(id);
        Assert.Equal($"[\"{ServerAuthOid}\"]", reloaded!.AllowedEKUs);
    }

    /// <summary>
    /// The UI has always sent this checkbox; it was absent from the request DTO and the entity
    /// mapping, so it silently did nothing.
    /// </summary>
    [Fact]
    public async Task UpdateAsync_persists_ExtendedKeyUsageCritical()
    {
        var dbName = $"eku-critical-{Guid.NewGuid():N}";
        var id = Guid.NewGuid();

        using (var seed = InMemoryDbContextFactory.Create(dbName))
        {
            seed.SigningProfiles.Add(new SigningProfileEntity { Id = id, Name = "sp", AllowedEKUs = "[]" });
            await seed.SaveChangesAsync();
        }

        using (var write = InMemoryDbContextFactory.Create(dbName))
        {
            await new SigningProfileService(write).UpdateAsync(id, new UpdateSigningProfileRequest
            {
                Name = "sp",
                AllowedEKUs = $"[\"{ServerAuthOid}\"]",
                ExtendedKeyUsageCritical = true,
            });
        }

        using var read = InMemoryDbContextFactory.Create(dbName);
        Assert.True((await new SigningProfileService(read).GetByIdAsync(id))!.ExtendedKeyUsageCritical);
    }
}
