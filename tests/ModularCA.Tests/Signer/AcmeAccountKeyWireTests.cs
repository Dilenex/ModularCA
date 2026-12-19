using System.Reflection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Signer;

/// <summary>
/// The ACME account keys over the wire: a key sealed through a remote signer opens through it,
/// and a node in front of a signer older than the ACME purpose gets a refusal saying the signer
/// is upgraded first, not a raw gRPC error, so the key's creation answers 503, new-account
/// answers serverInternal, and the start-time pass counts the key as unsupported and leaves it
/// in the clear, where it keeps working.
/// </summary>
[Collection(RemoteSignerCollection.Name)]
public sealed class AcmeAccountKeyWireTests
{
    /// <summary>A signer from before the ACME purpose, as the node sees one: a context naming it is malformed to it.</summary>
    public class SignerBeforeAcmeKeys : DispatchProxy
    {
        private ISigningService _inner = null!;

        /// <summary>An older signer over <paramref name="inner"/>.</summary>
        public static ISigningService Over(ISigningService inner)
        {
            var proxy = Create<ISigningService, SignerBeforeAcmeKeys>();
            ((SignerBeforeAcmeKeys)(object)proxy)._inner = inner;
            return proxy;
        }

        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (args!.Any(a => a is SigningContext { Purpose: SigningPurpose.AcmeExternalAccount }))
                throw new ArgumentException("'AcmeExternalAccount' is not a signing purpose.", "context.purpose");
            try
            {
                return targetMethod!.Invoke(_inner, args);
            }
            catch (TargetInvocationException ex)
            {
                throw ex.InnerException!;
            }
        }
    }

    [Fact]
    public async Task A_key_sealed_through_a_remote_signer_opens_through_it_bound_to_its_row()
    {
        var world = SignerTestWorld.Create();
        await using var hosted = await HostedSigner.StartAsync(world);
        using var client = hosted.Connect();
        var key = new AcmeEabKeyEntity { KeyId = "eab-wire" };
        var secret = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);

        key.HmacKeyWrapped = await AcmeEabKeyMaterial.SealAsync(client, secret, key.Id, null, null);

        Assert.Equal(secret, await AcmeEabKeyMaterial.OpenAsync(client, key, null));
        var moved = new AcmeEabKeyEntity { KeyId = "eab-moved", HmacKeyWrapped = key.HmacKeyWrapped };
        await Assert.ThrowsAsync<SigningRefusedException>(() => AcmeEabKeyMaterial.OpenAsync(client, moved, null));
    }

    [Fact]
    public async Task A_signer_that_predates_acme_account_keys_is_named_as_one_to_upgrade_first()
    {
        var world = SignerTestWorld.Create();
        await using var older = await HostedSigner.StartAsync(SignerBeforeAcmeKeys.Over(HostedSigner.InProcessOver(world)));
        using var client = older.Connect();

        var seal = await Assert.ThrowsAsync<SigningRefusedException>(() =>
            AcmeEabKeyMaterial.SealAsync(client, new byte[32], Guid.NewGuid(), null, null));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, seal.Reason);
        Assert.Contains("predates sealed ACME account keys", seal.Message);
        Assert.Contains("Upgrade the signer first", seal.Message);

        var sealedElsewhere = new AcmeEabKeyEntity { KeyId = "eab-new", HmacKeyWrapped = Convert.ToBase64String(new byte[120]) };
        var open = await Assert.ThrowsAsync<SigningRefusedException>(() => AcmeEabKeyMaterial.OpenAsync(client, sealedElsewhere, null));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, open.Reason);
        Assert.True((await client.HealthAsync()).Unlocked);
    }

    /// <summary>
    /// The start-time pass in front of an older signer: the key in the clear is counted as
    /// unsupported, not as a failure, and left as it is, so new-account keeps reading it.
    /// </summary>
    [Fact]
    public async Task The_start_pass_in_front_of_an_older_signer_leaves_the_key_in_the_clear_as_unsupported()
    {
        var world = SignerTestWorld.Create();
        await using var older = await HostedSigner.StartAsync(SignerBeforeAcmeKeys.Over(HostedSigner.InProcessOver(world)));
        using var client = older.Connect();
        await using (var db = world.OpenDb())
        {
            db.AcmeEabKeys.Add(new AcmeEabKeyEntity { KeyId = "eab-clear", HmacKey = AcmeEabKeyMaterial.Base64UrlEncode(new byte[32]) });
            await db.SaveChangesAsync();
        }

        SealedSecretResealReport report;
        await using (var db = world.OpenDb())
            report = await new SealedSecretReseal(db, client, new RecordingAuditService(), NullLogger<SealedSecretReseal>.Instance).RunAsync();

        Assert.Equal(1, report.Left[nameof(SigningRefusalReason.OperationUnsupported)]);
        Assert.False(report.Left.ContainsKey(SealedSecretResealReport.Failed));
        Assert.Equal(1, report.AwaitingEabKeys);
        await using var read = world.OpenDb();
        var key = read.AcmeEabKeys.Single();
        Assert.NotNull(key.HmacKey);
        Assert.Null(key.HmacKeyWrapped);
    }
}
