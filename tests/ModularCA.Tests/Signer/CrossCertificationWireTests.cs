using System.Reflection;
using ModularCA.Shared.Signing;
using Xunit;
using Wire = ModularCA.Signer.Wire;

namespace ModularCA.Tests.Signer;

/// <summary>
/// The wire half of cross-certification (<c>docs/plans/ca-rekey-design.md</c>, section 8): the
/// new purpose crosses as its name, and a node in front of a signer that predates it is refused
/// with a call to upgrade the signer first.
/// </summary>
[Collection(RemoteSignerCollection.Name)]
public sealed class CrossCertificationWireTests
{
    [Fact]
    public void The_cross_certification_purpose_crosses_as_its_name()
    {
        var context = SigningContext.ForCa("wire-test", SigningPurpose.CaCrossCertification, Guid.NewGuid(), Guid.NewGuid()) with { CeremonyId = Guid.NewGuid() };

        var wire = Wire.WireMapping.ToWire(context);

        Assert.Equal("CaCrossCertification", wire.Purpose);
        Assert.Equal(context.Purpose, Wire.WireMapping.FromWire(wire).Purpose);
        Assert.Equal(context.CeremonyId, Wire.WireMapping.FromWire(wire).CeremonyId);
    }

    /// <summary>A signer from before cross-certification, as the node sees one: a context naming the new purpose is malformed to it.</summary>
    public class SignerBeforeCrossCertification : DispatchProxy
    {
        private ISigningService _inner = null!;

        /// <summary>An older signer over <paramref name="inner"/>.</summary>
        public static ISigningService Over(ISigningService inner)
        {
            var proxy = Create<ISigningService, SignerBeforeCrossCertification>();
            ((SignerBeforeCrossCertification)(object)proxy)._inner = inner;
            return proxy;
        }

        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name == nameof(ISigningService.SignAsync) && args![3] is SigningContext { Purpose: SigningPurpose.CaCrossCertification })
                throw new ArgumentException("'CaCrossCertification' is not a signing purpose.", "context.purpose");
            try
            {
                return targetMethod.Invoke(_inner, args);
            }
            catch (TargetInvocationException ex)
            {
                throw ex.InnerException!;
            }
        }
    }

    /// <summary>A node in front of a signer that predates cross-certification: the signature is refused as a call to upgrade the signer for, and the signer stays healthy.</summary>
    [Fact]
    public async Task A_signer_that_predates_cross_certification_is_named_as_one_to_upgrade_first()
    {
        var world = SignerTestWorld.Create();
        await using var older = await HostedSigner.StartAsync(SignerBeforeCrossCertification.Over(HostedSigner.InProcessOver(world)));
        using var client = older.Connect();

        var sign = await Assert.ThrowsAsync<SigningRefusedException>(() => client.SignAsync(world["ca-ec"].Ref, SignatureAlgorithm.ForPublicKey(world["ca-ec"].PublicKey), [0x30, 0x00],
            SigningContext.ForCa("wire-test", SigningPurpose.CaCrossCertification, world.CaEcId, world.SpaceA)));

        Assert.Equal(SigningRefusalReason.OperationUnsupported, sign.Reason);
        Assert.Contains("predates cross-certification", sign.Message);
        Assert.Contains("Upgrade the signer first", sign.Message);
        Assert.True((await client.HealthAsync()).Unlocked);
    }
}
