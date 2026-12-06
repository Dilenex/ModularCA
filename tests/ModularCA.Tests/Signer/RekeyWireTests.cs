using System.Reflection;
using Grpc.Core;
using ModularCA.Shared.Signing;
using Xunit;
using Wire = ModularCA.Signer.Wire;

namespace ModularCA.Tests.Signer;

/// <summary>
/// The wire half of CA re-key (<c>docs/plans/ca-rekey-design.md</c>, section 7): the key
/// generation and state a listed key carries, the new purpose and usage, the activation call, and
/// a node in front of a signer that predates them, which is refused before anything changes.
/// </summary>
[Collection(RemoteSignerCollection.Name)]
public sealed class RekeyWireTests
{
    [Fact]
    public void A_listed_key_carries_its_generation_and_state_across_the_wire()
    {
        var info = new KeyInfo(new KeyRef(Guid.NewGuid()), [1, 2, 3], KeyKind.Ca, Guid.NewGuid(), Guid.NewGuid(), SignerHealth.SoftwareBackend, 2, "RevocationOnly");

        var back = Wire.WireMapping.FromWire(Wire.WireMapping.ToWire(info));

        Assert.Equal(2, back.Generation);
        Assert.Equal("RevocationOnly", back.State);
        Assert.Equal(info.Key, back.Key);
        Assert.Equal(info.Kind, back.Kind);
    }

    /// <summary>A signer older than the fields sends neither: the node reads "not known", never a generation 0 or a state of its own.</summary>
    [Fact]
    public void A_listed_key_from_an_older_signer_has_no_generation_and_no_state()
    {
        var wire = Wire.WireMapping.ToWire(new KeyInfo(new KeyRef(Guid.NewGuid()), [1], KeyKind.Ca, Guid.NewGuid(), null, SignerHealth.SoftwareBackend));
        Assert.False(wire.HasGeneration);
        Assert.Equal(string.Empty, wire.State);

        var back = Wire.WireMapping.FromWire(wire);

        Assert.Null(back.Generation);
        Assert.Null(back.State);
        var zero = Wire.WireMapping.ToWire(new KeyInfo(new KeyRef(Guid.NewGuid()), [1], KeyKind.Ca, null, null, SignerHealth.SoftwareBackend, 0, null));
        Assert.True(zero.HasGeneration);
        Assert.Equal(0, Wire.WireMapping.FromWire(zero).Generation);
    }

    [Fact]
    public void The_rekey_purpose_and_usage_cross_as_their_names()
    {
        var context = SigningContext.ForCa("wire-test", SigningPurpose.CaRekey, Guid.NewGuid(), Guid.NewGuid()) with { CeremonyId = Guid.NewGuid() };
        var wire = Wire.WireMapping.ToWire(context);
        Assert.Equal("CaRekey", wire.Purpose);
        Assert.Equal(context.Purpose, Wire.WireMapping.FromWire(wire).Purpose);
        Assert.Equal(context.CeremonyId, Wire.WireMapping.FromWire(wire).CeremonyId);

        var spec = Wire.WireMapping.ToWire(new KeySpec("ML-DSA-65", "", Usage: KeySpec.RekeyUsage));
        Assert.Equal("ca-rekey", spec.Usage);
        Assert.Equal(KeySpec.RekeyUsage, Wire.WireMapping.FromWire(spec).Usage);
    }

    /// <summary>A key's last CRL is asked for as final across the wire: the marker crosses, and an ordinary CRL's context carries none.</summary>
    [Fact]
    public void The_final_crl_marker_crosses_the_wire()
    {
        var plain = SigningContext.ForCa("wire-test", SigningPurpose.Crl, Guid.NewGuid(), Guid.NewGuid());

        var back = Wire.WireMapping.FromWire(Wire.WireMapping.ToWire(FinalCrl.Mark(plain)));

        Assert.True(FinalCrl.IsFinal(back));
        Assert.Equal(SigningPurpose.Crl, back.Purpose);
        Assert.False(FinalCrl.IsFinal(Wire.WireMapping.FromWire(Wire.WireMapping.ToWire(plain))));
    }

    /// <summary>A signer from before CA re-key, as the node sees one: no activation call, and a context naming the new purpose is malformed to it.</summary>
    public class SignerBeforeTheRekey : DispatchProxy
    {
        private ISigningService _inner = null!;

        /// <summary>An older signer over <paramref name="inner"/>.</summary>
        public static ISigningService Over(ISigningService inner)
        {
            var proxy = Create<ISigningService, SignerBeforeTheRekey>();
            ((SignerBeforeTheRekey)(object)proxy)._inner = inner;
            return proxy;
        }

        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name == nameof(ISigningService.ActivateCaKeyAsync))
                throw new RpcException(new Status(StatusCode.Unimplemented, "Method is unimplemented."));
            if (targetMethod.Name == nameof(ISigningService.SignAsync) && args![3] is SigningContext { Purpose: SigningPurpose.CaRekey })
                throw new ArgumentException("'CaRekey' is not a signing purpose.", "context.purpose");
            if (targetMethod.Name == nameof(ISigningService.GenerateKeyAsync) && args![0] is KeySpec { Usage: KeySpec.RekeyUsage })
                return Task.FromException<GeneratedKey>(new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                    "The signer generates keys for X.509 (no usage) or SSH ('ssh'), not for usage 'ca-rekey'."));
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

    /// <summary>
    /// A node in front of a signer that predates CA re-key: the new key is refused before it is
    /// generated, a signature under the new purpose and an activation are refused as calls to
    /// upgrade the signer for; nothing is written on either side.
    /// </summary>
    [Fact]
    public async Task A_signer_that_predates_the_rekey_refuses_it_and_is_named_as_one_to_upgrade_first()
    {
        var world = SignerTestWorld.Create();
        await using var older = await HostedSigner.StartAsync(SignerBeforeTheRekey.Over(HostedSigner.InProcessOver(world)));
        using var client = older.Connect();
        var ceremony = SigningContext.ForScope("wire-test", SigningPurpose.Ceremony, world.SpaceA, world.CaEcId);

        var generate = await Assert.ThrowsAsync<SigningRefusedException>(() => client.GenerateKeyAsync(new KeySpec("ECDSA", "P-384", Usage: KeySpec.RekeyUsage), ceremony));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, generate.Reason);

        var activate = await Assert.ThrowsAsync<SigningRefusedException>(() => client.ActivateCaKeyAsync(new KeyRef(Guid.NewGuid()), ceremony));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, activate.Reason);
        Assert.Contains("predates CA re-key", activate.Message);
        Assert.Contains("Upgrade the signer first", activate.Message);

        var sign = await Assert.ThrowsAsync<SigningRefusedException>(() => client.SignAsync(world["ca-ec"].Ref, SignatureAlgorithm.ForPublicKey(world["ca-ec"].PublicKey), [0x30, 0x00],
            SigningContext.ForCa("wire-test", SigningPurpose.CaRekey, world.CaEcId, world.SpaceA)));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, sign.Reason);
        Assert.Contains("predates CA re-key", sign.Message);
        Assert.True((await client.HealthAsync()).Unlocked);
    }

    /// <summary>The activation crosses the wire to the signer, which refuses a key that is no staged new key with its own reason.</summary>
    [Fact]
    public async Task An_activation_crosses_the_wire_and_comes_back_with_the_signers_refusal()
    {
        var world = SignerTestWorld.Create();
        await using var signer = await HostedSigner.StartAsync(HostedSigner.InProcessOver(world));
        using var client = signer.Connect();

        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => client.ActivateCaKeyAsync(world["ca-ec"].Ref,
            SigningContext.ForScope("wire-test", SigningPurpose.Ceremony, world.SpaceA, world.CaEcId)));

        Assert.Equal(SigningRefusalReason.CaMismatch, refused.Reason);
        Assert.Contains("staged new key", refused.Message);
        var wrongPurpose = await Assert.ThrowsAsync<SigningRefusedException>(() => client.ActivateCaKeyAsync(world["ca-ec"].Ref,
            SigningContext.ForCa("wire-test", SigningPurpose.Certificate, world.CaEcId, world.SpaceA)));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, wrongPurpose.Reason);
    }
}
