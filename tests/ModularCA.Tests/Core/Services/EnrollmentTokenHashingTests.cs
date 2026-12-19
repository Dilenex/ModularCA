using ModularCA.Shared.Entities;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// Pins the one property that makes an enrollment token a credential rather than a database
/// row: what is stored is not what is issued.
/// <para>
/// These tokens are SCEP's challenge password and the bearer value the public enrollment
/// controller accepts, so a readable <c>EnrollmentTokens.Token</c> column was enrollment rights
/// against every certificate authority it covered, for as long as the rows lived. The column now
/// holds a SHA-256 hash and every lookup hashes the presented value first — the same scheme
/// <c>JwtTokenService.HashRefreshToken</c> has always used for refresh tokens.
/// </para>
/// </summary>
public class EnrollmentTokenHashingTests
{
    /// <summary>An instance CA, where a token bound to no CA and no space is valid.</summary>
    private static readonly CertificateAuthorityEntity InstanceCa = new() { Id = Guid.NewGuid(), Name = "instance" };

    private static string Sha256Hex(string s) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)));

    [Fact]
    public async Task A_created_token_is_returned_once_and_the_row_holds_only_its_hash()
    {
        var dbName = $"test-{Guid.NewGuid():N}";
        string issued;
        using (var db = InMemoryDbContextFactory.Create(dbName))
        {
            issued = await new EnrollmentTokenService(db).GenerateTokenAsync(
                Guid.NewGuid(), TimeSpan.FromHours(1));
        }

        Assert.False(string.IsNullOrWhiteSpace(issued));

        // A fresh context, so this reads the store rather than the change tracker.
        using var reader = InMemoryDbContextFactory.Create(dbName);
        var row = await reader.EnrollmentTokens.AsNoTracking().SingleAsync();

        // The value stored is not the value issued.
        Assert.NotEqual(issued, row.Token);
        Assert.Equal(Sha256Hex(issued), row.Token);

        // And the plaintext is nowhere in the row at all — not under another column.
        Assert.DoesNotContain(issued, new[]
        {
            row.Token, row.SubjectRestriction, row.SANRestriction, row.Protocol,
            row.CmpReferenceValue, row.CmpSecretHashBase64, row.CmpSecretWrapped,
        }.Where(v => v != null)!);
    }

    [Fact]
    public async Task The_issued_token_validates_against_the_stored_hash()
    {
        using var db = InMemoryDbContextFactory.Create();
        var service = new EnrollmentTokenService(db);

        // Unlimited uses: the consume step issues an ExecuteUpdate the in-memory provider cannot
        // run, and what is under test here is the hashed lookup, not the decrement.
        var issued = await service.GenerateTokenAsync(Guid.NewGuid(), TimeSpan.FromHours(1), maxUses: 0);

        var (ok, error) = await service.ValidateAndConsumeAsync(issued, "CN=host.example.com", "SCEP", InstanceCa);

        Assert.True(ok, error);
        Assert.NotNull(await service.GetByTokenAsync(issued));
    }

    [Fact]
    public async Task A_spent_token_no_longer_validates_even_though_its_hash_still_matches()
    {
        // The consume itself is a single `UPDATE ... WHERE UsesRemaining > 0` issued through
        // ExecuteUpdateAsync, which the in-memory provider does not implement — the coverage
        // limit already stated on EnrollmentTokenConsumeTests. What is checked here is the half
        // that hashing touches: once the uses are gone, the hash still matches the presented
        // token and the token is refused anyway, so a correct hash is not by itself authority.
        using var db = InMemoryDbContextFactory.Create();
        var service = new EnrollmentTokenService(db);

        var issued = await service.GenerateTokenAsync(Guid.NewGuid(), TimeSpan.FromHours(1), maxUses: 1);
        var row = await db.EnrollmentTokens.SingleAsync();
        Assert.Equal(Sha256Hex(issued), row.Token);

        row.UsesRemaining = 0;
        await db.SaveChangesAsync();

        Assert.Null(await service.GetByTokenAsync(issued));

        var (ok, error) = await service.ValidateAndConsumeAsync(issued, "CN=x", "SCEP", InstanceCa);
        Assert.False(ok);
        Assert.Contains("maximum number of times", error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task An_invalid_token_is_refused()
    {
        using var db = InMemoryDbContextFactory.Create();
        var service = new EnrollmentTokenService(db);
        await service.GenerateTokenAsync(Guid.NewGuid(), TimeSpan.FromHours(1), maxUses: 0);

        var (ok, error) = await service.ValidateAndConsumeAsync("not-a-token", "CN=x", "SCEP", InstanceCa);

        Assert.False(ok);
        Assert.Contains("Invalid", error!, StringComparison.OrdinalIgnoreCase);
        Assert.Null(await service.GetByTokenAsync("not-a-token"));
    }

    [Fact]
    public async Task The_stored_value_cannot_be_replayed_as_a_token()
    {
        // The point of the change: someone who reads the table gets the hash, and the hash is
        // not a credential. Presenting it is presenting the hash of the hash.
        using var db = InMemoryDbContextFactory.Create();
        var service = new EnrollmentTokenService(db);
        await service.GenerateTokenAsync(Guid.NewGuid(), TimeSpan.FromHours(1), maxUses: 0);

        var stored = (await db.EnrollmentTokens.AsNoTracking().SingleAsync()).Token;

        var (ok, _) = await service.ValidateAndConsumeAsync(stored, "CN=x", "SCEP", InstanceCa);

        Assert.False(ok);
        Assert.Null(await service.GetByTokenAsync(stored));
    }

    [Fact]
    public async Task A_cmp_credential_hashes_its_token_column_and_keeps_the_pbmac_secret_wrapped()
    {
        // PBMAC has to recompute a MAC, so the secret itself must survive somewhere. It survives
        // wrapped by the signer, under a key derived from the keystore: the row holds a blob the
        // node cannot open on its own, and the hashed lookup column stays a hash.
        using var db = InMemoryDbContextFactory.Create();
        var world = ModularCA.Tests.Signer.SignerTestWorld.Create();
        var signer = NewSigner(world);
        var service = new EnrollmentTokenService(db, signer);

        var (entity, plaintext) = await service.GenerateCmpSharedSecretAsync(
            Guid.NewGuid(), "printer-fleet", TimeSpan.FromHours(1), 0, null, null);

        Assert.Equal(Sha256Hex(plaintext), entity.Token);
        Assert.NotEqual(plaintext, entity.Token);

        Assert.NotNull(entity.CmpSecretWrapped);
        Assert.DoesNotContain(plaintext, entity.CmpSecretWrapped);
        Assert.Equal(plaintext[^4..], entity.CmpSecretLastFour);

        // And the signer, and only the signer, gives it back.
        var recovered = await signer.UnwrapSecretAsync(
            Convert.FromBase64String(entity.CmpSecretWrapped!),
            new ModularCA.Shared.Signing.SigningContext(
                "test", ModularCA.Shared.Signing.SigningPurpose.Cmp, null, null));
        Assert.Equal(plaintext, Encoding.UTF8.GetString(recovered));
    }

    [Fact]
    public async Task A_cmp_credential_is_not_provisioned_at_all_without_the_signer()
    {
        // The alternative to wrapping would be storing the secret in the clear, which is what
        // this replaced; there is no fallback to it.
        using var db = InMemoryDbContextFactory.Create();
        var service = new EnrollmentTokenService(db);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "printer-fleet", TimeSpan.FromHours(1), 0, null, null));
        Assert.Empty(db.EnrollmentTokens);
    }

    [Fact]
    public async Task An_expired_or_revoked_cmp_credential_does_not_hold_its_reference_value()
    {
        // Only a usable credential holds a reference value. One that expired or was revoked used
        // to block the value for good, and the list hid it, so it could not even be revoked.
        using var db = InMemoryDbContextFactory.Create();
        var service = new EnrollmentTokenService(db, NewSigner(ModularCA.Tests.Signer.SignerTestWorld.Create()));

        var (first, _) = await service.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "printer-fleet", TimeSpan.FromHours(1), 0, null, null);
        var conflict = await Assert.ThrowsAsync<ModularCA.Shared.Errors.ResourceConflictException>(
            () => service.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "printer-fleet", TimeSpan.FromHours(1), 0, null, null));
        Assert.Equal("MCA-RES-025", conflict.Code);

        first.ExpiresAt = DateTime.UtcNow.AddMinutes(-1);
        await db.SaveChangesAsync();
        var (second, secret) = await service.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "printer-fleet", TimeSpan.FromHours(1), 0, null, null, "Printers");
        Assert.Equal("Printers", second.Name);
        Assert.True(second.NamedTarget);

        // The lookup answers with the usable one, never the expired one beside it.
        var found = await service.ValidateAndConsumeCmpSecretAsync("printer-fleet", Encoding.UTF8.GetBytes(secret));
        Assert.Equal(second.Id, found?.Id);

        Assert.True(await service.RevokeTokenAsync(second.Id));
        var (third, _) = await service.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "printer-fleet", TimeSpan.FromHours(1), 0, null, null);
        Assert.NotEqual(second.Id, third.Id);
        Assert.NotNull((await service.GetByIdAsync(second.Id))!.RevokedAt);
    }

    [Fact]
    public async Task A_cmp_reference_value_is_held_per_CA_and_each_usable_credential_is_tried()
    {
        // Another CA's credential neither blocks the value (no 409 to learn it from) nor answers
        // for it; two usable ones at one CA are each tried, newest first.
        using var db = InMemoryDbContextFactory.Create();
        var service = new EnrollmentTokenService(db, NewSigner(ModularCA.Tests.Signer.SignerTestWorld.Create()));
        Guid caA = Guid.NewGuid(), caB = Guid.NewGuid();

        var (atA, secretA) = await service.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "fleet", TimeSpan.FromHours(1), 0, caA, null);
        var (atB, _) = await service.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "fleet", TimeSpan.FromHours(1), 0, caB, null);
        Assert.NotEqual(atA.Id, atB.Id);
        await Assert.ThrowsAsync<ModularCA.Shared.Errors.ResourceConflictException>(
            () => service.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "fleet", TimeSpan.FromHours(1), 0, caA, null));

        // A second usable credential at A, as two made at the same moment would leave.
        var (_, newerSecret) = await new EnrollmentTokenService(db, NewSigner(ModularCA.Tests.Signer.SignerTestWorld.Create()))
            .GenerateCmpSharedSecretAsync(Guid.NewGuid(), "fleet-later", TimeSpan.FromHours(1), 0, caA, null);
        var newer = await db.EnrollmentTokens.SingleAsync(t => t.CmpReferenceValue == "fleet-later");
        newer.CmpReferenceValue = "fleet";
        newer.CreatedAt = DateTime.UtcNow.AddMinutes(1);
        await db.SaveChangesAsync();

        Assert.Equal(atA.Id, (await service.ValidateAndConsumeCmpSecretAsync("fleet", Encoding.UTF8.GetBytes(secretA)))?.Id);
        Assert.Equal(newer.Id, (await service.ValidateAndConsumeCmpSecretAsync("fleet", Encoding.UTF8.GetBytes(newerSecret)))?.Id);
    }

    /// <summary>
    /// An unlimited token is noted too, though it spends nothing. A limited one is noted on the same
    /// path after its update, which the in-memory provider cannot run.
    /// </summary>
    [Fact]
    public async Task A_spent_token_is_noted_once_for_the_request_row_it_lets_in()
    {
        using var db = InMemoryDbContextFactory.Create();
        var token = new EnrollmentTokenEntity { Token = "hash", MaxUses = 0, UsesRemaining = 0, ExpiresAt = DateTime.UtcNow.AddHours(1) };
        db.EnrollmentTokens.Add(token);
        await db.SaveChangesAsync();

        Assert.True(await EnrollmentTokenService.TryConsumeUseAsync(db, token));

        Assert.Equal(token.Id, ModularCA.Core.Services.Journal.IssuanceNotes.TakeUsedEnrollmentTokenId(db));
        Assert.Null(ModularCA.Core.Services.Journal.IssuanceNotes.TakeUsedEnrollmentTokenId(db));
    }

    /// <summary>An in-process signer over a throwaway keystore world, for the wrap the CMP credential needs.</summary>
    private static ModularCA.Shared.Signing.ISigningService NewSigner(ModularCA.Tests.Signer.SignerTestWorld world)
        => new ModularCA.Keystore.Signing.InProcessSigningService(
            world.Keystore,
            world.Scopes,
            new ModularCA.Keystore.Signing.DatabaseSignerAuditSink(world.Scopes),
            world.Persistence,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Keystore.Signing.InProcessSigningService>.Instance,
            unlocked: true);
}
