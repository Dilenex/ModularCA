using System.Reflection;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.CertProfiles;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Models.Issuance;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Kem;

/// <summary>
/// The profile save check (<see cref="CertProfileKeyUsageCheck"/>, run by the console, the API
/// and policy files) for a profile that lists an ML-KEM set by name, and how the issue-with-key
/// endpoints turn a form into a request for an ML-KEM key.
/// </summary>
public sealed class MlKemProfileTests
{
    private static CertProfileEntity Profile(string keyUsages, string extended, string algorithms) => new()
    {
        Name = "Encryption", KeyUsages = keyUsages, ExtendedKeyUsages = extended, AllowedKeyAlgorithms = algorithms,
        AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]",
    };

    [Theory]
    [InlineData("[\"digitalSignature\"]", "[\"emailProtection\"]", "[\"ML-KEM-768\"]", "Add keyEncipherment to the certificate profile's key usages.")]
    [InlineData("[]", "[\"emailProtection\"]", "[\"ML-KEM-768\"]", "Add keyEncipherment to the certificate profile's key usages.")]
    [InlineData("[\"digitalSignature\"]", "[\"emailProtection\"]", "[\"RSA\",\"ECDSA\",\"ML-KEM-1024\"]", "Add keyEncipherment to the certificate profile's key usages.")]
    [InlineData("[\"keyEncipherment\"]", "[\"serverAuth\",\"emailProtection\"]", "[\"ML-KEM-768\"]", "Remove serverAuth (1.3.6.1.5.5.7.3.1) from the certificate profile's extended key usages.")]
    [InlineData("[\"keyEncipherment\"]", "[\"1.3.6.1.5.5.7.3.1\"]", "[\"ml-kem-512\"]", "Remove serverAuth (1.3.6.1.5.5.7.3.1) from the certificate profile's extended key usages.")]
    public async Task A_profile_that_lists_ml_kem_with_usages_that_do_not_fit_is_refused_with_what_to_change(
        string keyUsages, string extended, string algorithms, string remediation)
    {
        using var db = InMemoryDbContextFactory.Create();
        MlKemServerKeyTests.Desk.AddCatalog(db);

        var refusal = await CertProfileKeyUsageCheck.RefusalAsync(db, Profile(keyUsages, extended, algorithms));

        Assert.NotNull(refusal);
        Assert.Equal(ErrorCodes.KeyUsageUnusableForKey, refusal!.Code);
        Assert.StartsWith(remediation, refusal.Remediation);
    }

    [Theory]
    [InlineData("[\"keyEncipherment\"]", "[\"emailProtection\"]", "[\"ML-KEM-768\"]")]
    [InlineData("[\"digitalSignature\",\"keyEncipherment\"]", "[\"emailProtection\",\"1.3.6.1.4.1.99999.7\"]", "[\"RSA\",\"ML-KEM-512\",\"ML-KEM-1024\"]")]
    [InlineData("[\"digitalSignature\"]", "[\"serverAuth\"]", "[\"RSA\",\"ECDSA\"]")]
    public async Task A_profile_whose_usages_fit_or_that_lists_no_ml_kem_is_saved(string keyUsages, string extended, string algorithms)
    {
        using var db = InMemoryDbContextFactory.Create();
        MlKemServerKeyTests.Desk.AddCatalog(db);
        Assert.Null(await CertProfileKeyUsageCheck.RefusalAsync(db, Profile(keyUsages, extended, algorithms)));
    }

    [Fact]
    public async Task Creating_a_profile_through_the_service_runs_the_check()
    {
        using var db = InMemoryDbContextFactory.Create();
        MlKemServerKeyTests.Desk.AddCatalog(db);
        var service = new CertProfileService(db);

        var refusal = await Assert.ThrowsAsync<ConfigurationValidationException>(() => service.CreateAsync(new CreateCertProfileRequest
        {
            Name = "TLS and KEM", KeyUsages = "[\"keyEncipherment\"]", ExtendedKeyUsages = "[\"serverAuth\"]", AllowedKeyAlgorithms = "[\"ML-KEM-768\"]",
        }));

        Assert.Contains("serverAuth", refusal.Message);
        Assert.Empty(db.CertProfiles.Where(p => p.Name == "TLS and KEM"));
    }

    /// <summary>The certificate list names an ML-KEM key by its set and finds it under the family filter.</summary>
    [Fact]
    public void The_certificate_list_names_an_ml_kem_key_and_filters_it_by_family()
    {
        var controller = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCertificateController");
        var parse = controller.GetMethod("ParseKeyInfo", BindingFlags.NonPublic | BindingFlags.Static)!;
        var matches = controller.GetMethod("KeyAlgorithmMatches", BindingFlags.NonPublic | BindingFlags.Static)!;
        var certificate = MlKemSeamTests.CertificateFor(ModularCA.Shared.Signing.Kem.MlKem.GenerateKeyPair("ML-KEM-1024").Public);

        var (algorithm, size, signature) = ((string, string, string))parse.Invoke(null, [certificate.GetEncoded()])!;

        Assert.Equal(("ML-KEM-1024", ""), (algorithm, size));
        Assert.Equal("ML-DSA-65", signature);
        Assert.True((bool)matches.Invoke(null, ["ML-KEM-1024", "ML-KEM"])!);
        Assert.False((bool)matches.Invoke(null, ["ML-KEM-1024", "ML-DSA"])!);
    }

    /// <summary>The form's subject and names become the request's subject and its overrides, as they do for a request with a CSR.</summary>
    [Fact]
    public void The_issue_with_key_endpoints_keep_the_form_s_names_as_overrides()
    {
        var controller = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminIssuanceController");
        var map = controller.GetMethod("KeyEstablishmentRequestOf", BindingFlags.NonPublic | BindingFlags.Static)!;
        var form = new IssueWithKeyRequest
        {
            Subject = new() { ["CN"] = "mail-01", ["O"] = "Example Lab" },
            Sans = [new SanOverride { Type = "email", Value = "mail-01@example.test" }, new SanOverride { Type = "DNS", Value = " " }],
            KeyAlgorithm = "ML-KEM-768", CertProfileId = Guid.NewGuid(), SigningProfileId = Guid.NewGuid(),
            NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddDays(10),
        };
        var requestProfile = Guid.NewGuid();

        var admin = Assert.IsType<KeyEstablishmentRequest>(map.Invoke(null, [form, "CN=mail-01,O=Example Lab", requestProfile, true]));
        var user = Assert.IsType<KeyEstablishmentRequest>(map.Invoke(null, [form, "CN=mail-01,O=Example Lab", requestProfile, false]));

        Assert.Equal("CN=mail-01,O=Example Lab", admin.SubjectDn);
        Assert.Equal(["EMAIL:mail-01@example.test"], admin.SubjectAlternativeNames);
        Assert.Equal(form.Subject, admin.SubjectOverrides);
        Assert.Equal("mail-01@example.test", Assert.Single(admin.SanOverrides!).Value);
        Assert.Equal((form.CertProfileId, form.SigningProfileId, (Guid?)requestProfile), (admin.CertProfileId, admin.SigningProfileId, admin.RequestProfileId));
        Assert.Equal((form.NotBefore, form.NotAfter), (admin.RequestedNotBefore, admin.RequestedNotAfter));
        Assert.Equal((null, null), (user.RequestedNotBefore, user.RequestedNotAfter));
    }
}
