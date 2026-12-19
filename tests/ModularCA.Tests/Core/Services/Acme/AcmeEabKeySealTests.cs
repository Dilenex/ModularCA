using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Signing;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// ACME external account binding keys kept sealed by the signer and bound to a CA, on SQLite so
/// the conditional statements run as they do on PostgreSQL: a sealed key binds an account and is
/// then erased; an unused key from a build that kept it in the clear keeps working and is sealed
/// by the start-time pass; a used one is erased by it; and a key bound to one CA is refused at
/// another exactly as a key that does not exist is.
/// </summary>
public sealed class AcmeEabKeySealTests : IDisposable
{
    private readonly SqliteConnection _connection = new("DataSource=:memory:");
    private readonly SettingsTestSigner _signer = new();

    public AcmeEabKeySealTests()
    {
        _connection.Open();
        using var db = Context();
        db.Database.EnsureCreated();
    }

    public void Dispose() => _connection.Dispose();

    private ModularCADbContext Context() => new(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection).Options);

    /// <summary>A sealed EAB key named <paramref name="keyId"/>, optionally bound to <paramref name="caId"/>; returns its HMAC key.</summary>
    private async Task<byte[]> SealedKeyAsync(ModularCADbContext db, string keyId, Guid? caId = null)
    {
        var hmac = RandomNumberGenerator.GetBytes(32);
        var id = Guid.NewGuid();
        db.AcmeEabKeys.Add(new AcmeEabKeyEntity
        {
            Id = id,
            KeyId = keyId,
            HmacKeyWrapped = await AcmeEabKeyMaterial.SealAsync(_signer, hmac, id, caId, null),
            CertificateAuthorityId = caId,
        });
        await db.SaveChangesAsync();
        return hmac;
    }

    private static AcmeErrorResponse Problem(ObjectResultLike result) => Assert.IsType<AcmeErrorResponse>(result.Value);

    private sealed record ObjectResultLike(int? StatusCode, object? Value);

    private static ObjectResultLike Of(Microsoft.AspNetCore.Mvc.ObjectResult result) => new(result.StatusCode, result.Value);

    [Fact]
    public async Task A_sealed_key_binds_an_account_and_its_material_is_then_erased()
    {
        await using var db = Context();
        var ca = await AcmeEabHarness.SeedCaAsync(db);
        var hmac = await SealedKeyAsync(db, "eab-sealed");
        var (jwk, thumb) = AcmeEabHarness.NewKey();

        var result = Of(await AcmeEabHarness.NewAccountAsync(db, ca, jwk, thumb, AcmeEabHarness.Binding(hmac, "eab-sealed", jwk), signer: _signer));

        Assert.Equal(201, result.StatusCode);
        await using var read = Context();
        var key = await read.AcmeEabKeys.SingleAsync();
        Assert.True(key.IsUsed);
        Assert.NotNull(key.UsedByAccountId);
        Assert.Null(key.HmacKey);
        Assert.Null(key.HmacKeyWrapped);
    }

    [Fact]
    public async Task A_key_from_before_the_upgrade_still_binds_an_account_and_is_erased()
    {
        await using var db = Context();
        var ca = await AcmeEabHarness.SeedCaAsync(db);
        var hmac = await AcmeEabHarness.SeedEabKeyAsync(db, "eab-clear");
        var (jwk, thumb) = AcmeEabHarness.NewKey();

        var result = Of(await AcmeEabHarness.NewAccountAsync(db, ca, jwk, thumb, AcmeEabHarness.Binding(hmac, "eab-clear", jwk)));

        Assert.Equal(201, result.StatusCode);
        await using var read = Context();
        var key = await read.AcmeEabKeys.SingleAsync();
        Assert.True(key.IsUsed);
        Assert.Null(key.HmacKey);
    }

    /// <summary>
    /// A key bound to another CA gets the answer a key ID that does not exist gets, word for word,
    /// so a client cannot tell that the key exists; the key stays unused. Bound to the CA asked,
    /// the same key is accepted.
    /// </summary>
    [Fact]
    public async Task A_key_bound_to_another_ca_is_refused_as_an_unknown_key_and_accepted_at_its_own()
    {
        await using var db = Context();
        var ca = await AcmeEabHarness.SeedCaAsync(db);
        var other = new CertificateAuthorityEntity { Name = "Other CA", Label = "other", IsEnabled = true };
        db.CertificateAuthorities.Add(other);
        await db.SaveChangesAsync();
        var foreign = await SealedKeyAsync(db, "eab-foreign", other.Id);
        var own = await SealedKeyAsync(db, "eab-own", ca.Id);

        var (jwk, thumb) = AcmeEabHarness.NewKey();
        var refused = Of(await AcmeEabHarness.NewAccountAsync(db, ca, jwk, thumb, AcmeEabHarness.Binding(foreign, "eab-foreign", jwk), signer: _signer));
        var (jwk2, thumb2) = AcmeEabHarness.NewKey();
        var unknown = Of(await AcmeEabHarness.NewAccountAsync(db, ca, jwk2, thumb2, AcmeEabHarness.Binding(foreign, "eab-nowhere", jwk2), signer: _signer));

        Assert.Equal(unknown.StatusCode, refused.StatusCode);
        Assert.Equal(403, refused.StatusCode);
        Assert.Equal((Problem(unknown).Type, Problem(unknown).Detail), (Problem(refused).Type, Problem(refused).Detail));
        await using (var read = Context())
            Assert.False((await read.AcmeEabKeys.SingleAsync(k => k.KeyId == "eab-foreign")).IsUsed);

        var (jwk3, thumb3) = AcmeEabHarness.NewKey();
        var accepted = Of(await AcmeEabHarness.NewAccountAsync(db, ca, jwk3, thumb3, AcmeEabHarness.Binding(own, "eab-own", jwk3), signer: _signer));
        Assert.Equal(201, accepted.StatusCode);
    }

    /// <summary>
    /// A binding of the wrong shape, from members that are not strings to a signature that is not
    /// base64url, is an ACME problem document (400 malformed), never a server error, and is refused
    /// before the signer is asked to open the key: the signer opens nothing and the key stays unused.
    /// </summary>
    [Fact]
    public async Task A_malformed_binding_is_refused_as_malformed_before_the_key_is_opened()
    {
        await using var db = Context();
        var ca = await AcmeEabHarness.SeedCaAsync(db);
        var hmac = await SealedKeyAsync(db, "eab-sealed");
        var (jwk, thumb) = AcmeEabHarness.NewKey();
        var good = AcmeEabHarness.Binding(hmac, "eab-sealed", jwk);
        string Member(string name) => good.GetProperty(name).GetString()!;
        string Header(object header) => AcmeEabHarness.B64(System.Text.Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(header)));

        object[] malformed =
        [
            "not-an-object",
            new { @protected = 5, payload = Member("payload"), signature = Member("signature") },
            new { @protected = Member("protected"), payload = new { }, signature = Member("signature") },
            new { @protected = Member("protected"), payload = Member("payload"), signature = "***not base64***" },
            new { @protected = Header(new { alg = "HS256", kid = 1 }), payload = Member("payload"), signature = Member("signature") },
            new { @protected = Header(new { alg = 7, kid = "eab-sealed" }), payload = Member("payload"), signature = Member("signature") },
            new { @protected = Header(new[] { 1, 2 }), payload = Member("payload"), signature = Member("signature") },
        ];
        foreach (var binding in malformed)
        {
            var result = Of(await AcmeEabHarness.NewAccountAsync(db, ca, jwk, thumb, System.Text.Json.JsonSerializer.SerializeToElement(binding), signer: _signer));
            Assert.Equal(400, result.StatusCode);
            Assert.Equal("urn:ietf:params:acme:error:malformed", Problem(result).Type);
        }

        Assert.Equal(0, _signer.Unwraps);
        await using var read = Context();
        Assert.False((await read.AcmeEabKeys.SingleAsync()).IsUsed);
    }

    /// <summary>A key shorter than 16 bytes, in the clear from an older build, is refused and not spent.</summary>
    [Fact]
    public async Task A_key_shorter_than_16_bytes_is_refused()
    {
        await using var db = Context();
        var ca = await AcmeEabHarness.SeedCaAsync(db);
        var shortKey = new byte[8];
        db.AcmeEabKeys.Add(new AcmeEabKeyEntity { KeyId = "eab-short", HmacKey = AcmeEabHarness.B64(shortKey) });
        await db.SaveChangesAsync();
        var (jwk, thumb) = AcmeEabHarness.NewKey();

        var result = Of(await AcmeEabHarness.NewAccountAsync(db, ca, jwk, thumb, AcmeEabHarness.Binding(shortKey, "eab-short", jwk)));

        Assert.Equal(500, result.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:serverInternal", Problem(result).Type);
        await using var read = Context();
        Assert.False((await read.AcmeEabKeys.SingleAsync()).IsUsed);
        await Assert.ThrowsAsync<ArgumentException>(() => AcmeEabKeyMaterial.SealAsync(_signer, shortKey, Guid.NewGuid(), null, null));
    }

    /// <summary>The start-time pass does not seal a key shorter than 16 bytes; it reports it as unreadable.</summary>
    [Fact]
    public async Task The_start_pass_leaves_a_short_key_unsealed_and_reports_it()
    {
        await using (var db = Context())
        {
            db.AcmeEabKeys.Add(new AcmeEabKeyEntity { KeyId = "eab-short", HmacKey = AcmeEabHarness.B64(new byte[8]) });
            await db.SaveChangesAsync();
        }

        SealedSecretResealReport report;
        await using (var db = Context())
            report = await new SealedSecretReseal(db, _signer, new RecordingAuditService(), NullLogger<SealedSecretReseal>.Instance).RunAsync();

        Assert.Equal(0, report.Resealed);
        Assert.Equal(1, report.Left[SealedSecretResealReport.Unreadable]);
        Assert.Equal(0, _signer.Wraps);
        await using var read = Context();
        Assert.Null((await read.AcmeEabKeys.SingleAsync()).HmacKeyWrapped);
    }

    /// <summary>A sealed key the signer will not open is a server error, and the key is not spent.</summary>
    [Fact]
    public async Task A_key_the_signer_cannot_open_is_refused_and_not_spent()
    {
        await using var db = Context();
        var ca = await AcmeEabHarness.SeedCaAsync(db);
        var hmac = await SealedKeyAsync(db, "eab-sealed");
        var (jwk, thumb) = AcmeEabHarness.NewKey();

        var result = Of(await AcmeEabHarness.NewAccountAsync(db, ca, jwk, thumb, AcmeEabHarness.Binding(hmac, "eab-sealed", jwk), signer: new SettingsTestSigner()));

        Assert.Equal(500, result.StatusCode);
        Assert.Equal("urn:ietf:params:acme:error:serverInternal", Problem(result).Type);
        await using var read = Context();
        var key = await read.AcmeEabKeys.SingleAsync();
        Assert.False(key.IsUsed);
        Assert.NotNull(key.HmacKeyWrapped);
    }

    /// <summary>
    /// The start-time pass over keys a build before 0.4.7 kept in the clear: the unused one is
    /// sealed, opens to the same key and still binds an account; the used one is erased; a second
    /// pass finds nothing to do.
    /// </summary>
    [Fact]
    public async Task The_start_pass_seals_an_unused_key_in_the_clear_and_erases_a_used_one()
    {
        byte[] hmac;
        await using (var db = Context())
        {
            hmac = await AcmeEabHarness.SeedEabKeyAsync(db, "eab-unused");
            db.AcmeEabKeys.Add(new AcmeEabKeyEntity { KeyId = "eab-used", HmacKey = "c3BlbnQ", IsUsed = true, UsedAt = DateTime.UtcNow });
            await db.SaveChangesAsync();
        }

        SealedSecretResealReport report;
        await using (var db = Context())
            report = await new SealedSecretReseal(db, _signer, new RecordingAuditService(), NullLogger<SealedSecretReseal>.Instance).RunAsync();

        Assert.Equal(1, report.Resealed);
        Assert.Equal(1, report.ErasedEabKeys);
        Assert.Equal(0, report.AwaitingEabKeys);
        Assert.Empty(report.Left);
        await using (var read = Context())
        {
            var unused = await read.AcmeEabKeys.SingleAsync(k => k.KeyId == "eab-unused");
            Assert.Null(unused.HmacKey);
            Assert.NotNull(unused.HmacKeyWrapped);
            Assert.Equal(hmac, await AcmeEabKeyMaterial.OpenAsync(_signer, unused, null));
            var used = await read.AcmeEabKeys.SingleAsync(k => k.KeyId == "eab-used");
            Assert.Null(used.HmacKey);
            Assert.Null(used.HmacKeyWrapped);
        }

        await using (var db = Context())
            Assert.Same(SealedSecretResealReport.Nothing, await new SealedSecretReseal(db, _signer, new RecordingAuditService(), NullLogger<SealedSecretReseal>.Instance).RunAsync());

        await using (var db = Context())
        {
            var ca = await AcmeEabHarness.SeedCaAsync(db);
            var (jwk, thumb) = AcmeEabHarness.NewKey();
            var bound = Of(await AcmeEabHarness.NewAccountAsync(db, ca, jwk, thumb, AcmeEabHarness.Binding(hmac, "eab-unused", jwk), signer: _signer));
            Assert.Equal(201, bound.StatusCode);
        }
    }

    /// <summary>
    /// While the signer cannot be reached an unused key stays in the clear, where new-account still
    /// reads it; the pass says it is to be run again and counts the key as awaiting.
    /// </summary>
    [Fact]
    public async Task An_unreachable_signer_leaves_the_key_in_the_clear_and_readable()
    {
        await using (var db = Context())
            await AcmeEabHarness.SeedEabKeyAsync(db, "eab-unused");
        var gone = new SettingsTestSigner { Unreachable = true };

        SealedSecretResealReport report;
        await using (var db = Context())
            report = await new SealedSecretReseal(db, gone, new RecordingAuditService(), NullLogger<SealedSecretReseal>.Instance).RunAsync();

        Assert.True(report.RunAgain);
        Assert.Equal(1, report.AwaitingEabKeys);
        await using var read = Context();
        var key = await read.AcmeEabKeys.SingleAsync();
        Assert.NotNull(key.HmacKey);
        Assert.Null(key.HmacKeyWrapped);
    }

    /// <summary>A key that was spent while the pass sealed it is not given an envelope back.</summary>
    [Fact]
    public async Task A_key_spent_while_it_is_sealed_stays_spent_and_erased()
    {
        await using (var db = Context())
            await AcmeEabHarness.SeedEabKeyAsync(db, "eab-racing");
        var racing = new SpendingSigner(_signer, () =>
        {
            using var db = Context();
            var id = db.AcmeEabKeys.Single().Id;
            Assert.True(AcmeEabKeyClaim.TryClaimAsync(db, id, DateTime.UtcNow).GetAwaiter().GetResult());
        });

        SealedSecretResealReport report;
        await using (var db = Context())
            report = await new SealedSecretReseal(db, racing, new RecordingAuditService(), NullLogger<SealedSecretReseal>.Instance).RunAsync();

        Assert.Equal(0, report.Resealed);
        Assert.Equal(1, report.Left[SealedSecretResealReport.Changed]);
        await using var read = Context();
        var key = await read.AcmeEabKeys.SingleAsync();
        Assert.True(key.IsUsed);
        Assert.Null(key.HmacKey);
        Assert.Null(key.HmacKeyWrapped);
    }

    /// <summary>The test signer, with something done the first time it wraps.</summary>
    private sealed class SpendingSigner(SettingsTestSigner inner, Action onWrap) : ISigningService
    {
        private bool _done;

        public Task<byte[]> WrapBoundSecretAsync(SecretKind kind, string binding, byte[] secret, SigningContext context, CancellationToken cancellationToken = default)
        {
            if (!_done) { _done = true; onWrap(); }
            return inner.WrapBoundSecretAsync(kind, binding, secret, context, cancellationToken);
        }
        public Task<byte[]> WrapSecretAsync(SecretKind kind, byte[] secret, SigningContext context, CancellationToken cancellationToken = default) => inner.WrapSecretAsync(kind, secret, context, cancellationToken);
        public Task<byte[]> UnwrapSecretAsync(byte[] wrapped, SigningContext context, CancellationToken cancellationToken = default) => inner.UnwrapSecretAsync(wrapped, context, cancellationToken);
        public Task<SignerHealth> HealthAsync(CancellationToken cancellationToken = default) => inner.HealthAsync(cancellationToken);
        public Task<byte[]> UnwrapBoundSecretAsync(byte[] wrapped, string binding, SigningContext context, CancellationToken cancellationToken = default) => inner.UnwrapBoundSecretAsync(wrapped, binding, context, cancellationToken);
        public Task<ResealedSecret> ResealSecretAsync(byte[] wrapped, string? binding, SigningContext context, CancellationToken cancellationToken = default) => ((ISigningService)inner).ResealSecretAsync(wrapped, binding, context, cancellationToken);
        public Task<byte[]> SignAsync(KeyRef key, SignatureAlgorithm algorithm, byte[] data, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> SignSshCertificateAsync(SshCertificateRequest request, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> DecryptAsync(KeyRef key, byte[] enveloped, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<GeneratedKey> GenerateKeyAsync(KeySpec spec, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<KeyRef> ImportKeyAsync(KeyMaterial material, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task CommitKeyAsync(KeyRef key, Guid certificateId, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> ExportKeyAsync(KeyRef key, ExportWrap wrap, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<KeyInfo>> ListKeysAsync(SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task RetireKeyAsync(KeyRef key, SigningContext context, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
