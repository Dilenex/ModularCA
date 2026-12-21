using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Est;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Cms;
using Xunit;
using X509Certificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Tests.Enrollment;

/// <summary>
/// What clients of a re-keyed root meet (<c>docs/plans/ca-rekey-design.md</c>, slice 3): the mTLS
/// middleware and the sign-in check with client certificates of the earlier key and of the new
/// one, EST re-enrollment with a certificate of the earlier key, a revoked one refused, the EST
/// bundle's rollover set, and SCEP refused once the root's key is no longer RSA.
/// </summary>
public sealed class CaRekeyRelyingPartyTests
{
    private static X509Certificate2 Net(X509Certificate certificate) => X509CertificateLoader.LoadCertificate(certificate.GetEncoded());

    private static bool Accepted(MtlsCredentialRefusal? refusal) => refusal is null or MtlsCredentialRefusal.None;

    /// <summary>A root with an old-key client certificate, a revoked one, then re-keyed to ECDSA P-384 and activated, and a new-key client certificate.</summary>
    private sealed record Rekeyed(RekeyWorld World, X509Certificate OldRoot, X509Certificate NewRoot, X509Certificate OldLeaf, X509Certificate RevokedLeaf, X509Certificate NewLeaf) : IAsyncDisposable
    {
        public ValueTask DisposeAsync() => World.DisposeAsync();
    }

    private static async Task<Rekeyed> RekeyedRootAsync()
    {
        var world = await RekeyWorld.CreateAsync();
        world.SetBaseUrl(world.Root);
        var oldRoot = world.Certificate(world.Root.CertificateId);
        var (_, oldLeaf) = await world.LeafAsync(world.Root, "client-before");
        var (revokedRow, revokedLeaf) = await world.LeafAsync(world.Root, "client-before-revoked");
        var staged = await world.StageAsync(world.Root, "ECDSA", 384, 10);
        await world.Rekey().ActivateAsync(world.Root.Id, "tester");
        var (_, newLeaf) = await world.LeafAsync(world.Root, "client-after");
        using (var db = world.W.World.OpenDb())
        {
            var tracked = db.Certificates.Single(c => c.CertificateId == revokedRow.CertificateId);
            tracked.Revoked = true;
            tracked.RevocationDate = DateTime.UtcNow;
            tracked.RevocationReason = "KeyCompromise";
            db.SaveChanges();
        }
        return new Rekeyed(world, oldRoot, staged.Certificate, oldLeaf, revokedLeaf, newLeaf);
    }

    /// <summary>
    /// A request through the real mTLS middleware with <paramref name="anchors"/> as the CA
    /// certificates it was started with. Returns the status and whether the request got through.
    /// </summary>
    private static Task<(int Status, bool Reached)> ThroughMtlsAsync(IEnumerable<X509Certificate> anchors, X509Certificate client, ModularCA.Database.ModularCADbContext db)
    {
        var trust = Activator.CreateInstance(ModularCA.Tests.Roles.ApiAssembly.TypeNamed(Ns + "Startup.MtlsTrustAnchors"))!;
        var list = (List<X509Certificate2>)trust.GetType().GetProperty("Certificates")!.GetValue(trust)!;
        foreach (var anchor in anchors)
            list.Add(Net(anchor));
        return ThroughMtlsAsync(trust, client, db);
    }

    private const string Ns = "ModularCA.API.";

    /// <summary>A request through the real mTLS middleware sharing the anchors object <paramref name="trust"/> (an <c>MtlsTrustAnchors</c>).</summary>
    private static async Task<(int Status, bool Reached)> ThroughMtlsAsync(object trust, X509Certificate client, ModularCA.Database.ModularCADbContext db)
    {
        const string ns = Ns;
        var reached = false;
        Microsoft.AspNetCore.Http.RequestDelegate next = _ => { reached = true; return Task.CompletedTask; };
        var config = new ModularCA.Shared.Models.Config.SystemConfig { Mtls = { Enabled = true, RequiredPaths = ["/api/v1/admin"] } };
        var middleware = Activator.CreateInstance(ModularCA.Tests.Roles.ApiAssembly.TypeNamed(ns + "Middleware.MtlsMiddleware"), [next, config, trust])!;

        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
        Microsoft.Extensions.DependencyInjection.ServiceCollectionServiceExtensions.AddSingleton(services, db);
        var context = new Microsoft.AspNetCore.Http.DefaultHttpContext
        {
            RequestServices = Microsoft.Extensions.DependencyInjection.ServiceCollectionContainerBuilderExtensions.BuildServiceProvider(services),
        };
        context.Request.Path = "/api/v1/admin/users";
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Loopback;
        context.Connection.ClientCertificate = Net(client);
        await (Task)middleware.GetType().GetMethod("InvokeAsync")!.Invoke(middleware, [context])!;
        return (context.Response.StatusCode, reached);
    }

    /// <summary>
    /// The middleware started after activation holds both root certificates (the anchor loader
    /// adds the revocation-only head): the earlier key's and the new key's client certificates
    /// get through and the revoked one is refused. Started before activation, with only the
    /// earlier root, it refuses the new key's certificate until it is restarted (the re-key's
    /// restart notice), and with only the new root it refuses the earlier key's.
    /// </summary>
    [Fact]
    public async Task The_mtls_middleware_admits_old_and_new_key_client_certificates_with_both_anchors_and_refuses_a_revoked_one()
    {
        await using var r = await RekeyedRootAsync();
        using var db = r.World.W.World.OpenDb();
        foreach (var leaf in new[] { r.OldLeaf, r.NewLeaf })
        {
            var (status, reached) = await ThroughMtlsAsync([r.NewRoot, r.OldRoot], leaf, db);
            Assert.True(reached, $"{leaf.SubjectDN} was answered {status}");
        }
        var revoked = await ThroughMtlsAsync([r.NewRoot, r.OldRoot], r.RevokedLeaf, db);
        Assert.False(revoked.Reached);
        Assert.Equal(403, revoked.Status);

        Assert.False((await ThroughMtlsAsync([r.OldRoot], r.NewLeaf, db)).Reached);
        Assert.True((await ThroughMtlsAsync([r.OldRoot], r.OldLeaf, db)).Reached);
        Assert.False((await ThroughMtlsAsync([r.NewRoot], r.OldLeaf, db)).Reached);
        Assert.True((await ThroughMtlsAsync([r.NewRoot], r.NewLeaf, db)).Reached);
    }

    /// <summary>
    /// mTLS trust anchors seeded from the database (the mTLS signing CAs groups name) take a re-key
    /// without a restart: the re-key service tells them at activation, and the same anchors, shared
    /// with a running middleware, then admit a client certificate of the new key as well as one of
    /// the earlier key. A re-certification tells them too, and its certificate is trusted. A
    /// refresh that finds no mTLS signing CA keeps the set there was.
    /// </summary>
    [Fact]
    public async Task Database_seeded_mtls_anchors_take_a_rekey_and_a_recertification_without_a_restart()
    {
        await using var world = await RekeyWorld.CreateAsync();
        world.SetBaseUrl(world.Root);
        using (var seed = world.W.World.OpenDb())
        {
            seed.CaGroups.Add(new CaGroupEntity { Name = "mtls-signers", DisplayName = "mTLS signers", MtlsSigningCaId = world.Root.Id });
            seed.CaGroups.Add(new CaGroupEntity { Name = "mtls-issuing", DisplayName = "mTLS issuing", MtlsSigningCaId = world.Issuing.Id });
            seed.SaveChanges();
        }
        var anchorsType = ModularCA.Tests.Roles.ApiAssembly.TypeNamed(Ns + "Startup.MtlsTrustAnchors");
        var anchors = anchorsType.GetMethod("FromDatabase")!.Invoke(null, [new Func<ModularCA.Database.ModularCADbContext>(world.W.World.OpenDb)])!;
        var listener = Assert.IsAssignableFrom<ModularCA.Shared.Interfaces.ICaCertificateChangeListener>(anchors);
        IReadOnlyList<X509Certificate2> Current() => (IReadOnlyList<X509Certificate2>)anchorsType.GetProperty("Current")!.GetValue(anchors)!;
        var (_, oldLeaf) = await world.LeafAsync(world.Root, "client-before");
        using var db = world.W.World.OpenDb();
        Assert.True((await ThroughMtlsAsync(anchors, oldLeaf, db)).Reached);

        await world.StageAsync(world.Root, "ECDSA", 384, 10);
        world.W.Db.ChangeTracker.Clear();
        var rekey = new CaRekeyService(world.W.Db, world.W.Signer, world.W.World.Keystore, new CaServiceUrlService(world.W.Db), world.Crls.AsService, world.W.Creation,
            NullLogger<CaRekeyService>.Instance, null, listener) { PendingResumeAfter = TimeSpan.Zero };
        await rekey.ActivateAsync(world.Root.Id, "tester");
        var (_, newLeaf) = await world.LeafAsync(world.Root, "client-after");

        Assert.True((await ThroughMtlsAsync(anchors, newLeaf, db)).Reached);
        Assert.True((await ThroughMtlsAsync(anchors, oldLeaf, db)).Reached);

        world.W.Db.ChangeTracker.Clear();
        var renewal = new CaCertificateRenewalService(world.W.Db, world.W.Signer, world.W.World.Keystore, new CaServiceUrlService(world.W.Db), world.Crls.AsService,
            NullLogger<CaCertificateRenewalService>.Instance, null, listener);
        var recertified = await renewal.RecertifyAsync(world.Issuing.Id, null, null, "tester");
        Assert.Contains(Current(), c => c.RawData.AsSpan().SequenceEqual(recertified.Renewed.RawCertificate));

        var before = Current().Count;
        using (var change = world.W.World.OpenDb())
        {
            change.CaGroups.RemoveRange(change.CaGroups.Where(g => g.MtlsSigningCaId != null));
            change.SaveChanges();
        }
        listener.CaCertificatesChanged();
        Assert.Equal(before, Current().Count);
    }

    /// <summary>
    /// The sign-in check of a presented client certificate (<see cref="MtlsCredentialStatus"/>):
    /// each key's certificate is accepted under the root certificate that issued it, and the
    /// revoked one is refused as revoked.
    /// </summary>
    [Fact]
    public async Task Sign_in_accepts_old_and_new_key_client_certificates_and_refuses_a_revoked_one()
    {
        await using var r = await RekeyedRootAsync();
        using var db = r.World.W.World.OpenDb();
        Assert.True(Accepted(await MtlsCredentialStatus.PresentedCertificateRefusalAsync(db, Net(r.OldLeaf), Net(r.OldRoot))));
        Assert.True(Accepted(await MtlsCredentialStatus.PresentedCertificateRefusalAsync(db, Net(r.NewLeaf), Net(r.NewRoot))));
        Assert.Equal(MtlsCredentialRefusal.CertificateRevoked, await MtlsCredentialStatus.PresentedCertificateRefusalAsync(db, Net(r.RevokedLeaf), Net(r.OldRoot)));
    }

    /// <summary>
    /// EST re-enrollment's judgment of the client certificate, through the real resolver: one of
    /// the earlier key is accepted (verified against the earlier root certificate, still in service
    /// for revocation), one of the new key against the new one, and a revoked one is refused.
    /// </summary>
    [Fact]
    public async Task Est_re_enrollment_accepts_an_old_key_client_certificate_and_refuses_a_revoked_one()
    {
        await using var r = await RekeyedRootAsync();
        var w = r.World.W;
        var root = r.World.Ca(r.World.Root.Id);
        using var db = w.World.OpenDb();
        var est = new EstService(db, w.World.Keystore, new CaResolverService(db), null!, null!,
            new StubSecurityPolicyService(new SecurityPolicyEntity { RequireMtlsOcspCheck = false }), null!, NullLogger<EstService>.Instance);
        var verify = typeof(EstService).GetMethod("VerifyPresentedCertificateAsync", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        async Task<(Guid? Issuer, string? Rejection)> JudgeAsync(X509Certificate client)
        {
            Func<string, Task> reject = reason => throw new InvalidOperationException(reason);
            try
            {
                return (await (Task<Guid>)verify.Invoke(est, [Net(client), root.Label, reject])!, null);
            }
            catch (InvalidOperationException ex)
            {
                return (null, ex.Message);
            }
        }

        var old = await JudgeAsync(r.OldLeaf);
        Assert.Null(old.Rejection);
        var fresh = await JudgeAsync(r.NewLeaf);
        Assert.Null(fresh.Rejection);
        Assert.Equal(root.CertificateId, fresh.Issuer);
        Assert.Contains("revoked", (await JudgeAsync(r.RevokedLeaf)).Rejection);
    }

    /// <summary>
    /// The EST bundle of the re-keyed root carries the rollover set: both root certificates and
    /// both links. A withdrawn link leaves it.
    /// </summary>
    [Fact]
    public async Task The_est_bundle_of_a_rekeyed_root_carries_the_rollover_set()
    {
        await using var r = await RekeyedRootAsync();
        var w = r.World.W;
        var root = r.World.Ca(r.World.Root.Id);
        var links = await r.World.Rekey().LinksAsync(root.Id);
        Assert.Equal(2, links.Count);

        async Task<List<byte[]>> BundleAsync()
        {
            using var db = w.World.OpenDb();
            var resolver = new CaResolverService(db);
            var est = new EstService(db, w.World.Keystore, resolver, null!, null!, new StubSecurityPolicyService(new SecurityPolicyEntity()), null!, NullLogger<EstService>.Instance);
            return new CmsSignedData(await est.GetCaCertsAsync(root.Label)).GetCertificates().EnumerateMatches(null).Select(c => c.GetEncoded()).ToList();
        }
        var bundle = await BundleAsync();
        foreach (var expected in new[] { r.OldRoot.GetEncoded(), r.NewRoot.GetEncoded() }.Concat(links.Select(l => l.Row.RawCertificate!)))
            Assert.Contains(bundle, c => c.AsSpan().SequenceEqual(expected));

        var own = links.Single(l => l.Kind == CaCertificateEntity.KindLinkOldWithNew);
        await r.World.Rekey().WithdrawLinkAsync(root.Id, own.Row.CertificateId, "tester");
        Assert.DoesNotContain(await BundleAsync(), c => c.AsSpan().SequenceEqual(own.Row.RawCertificate));
    }

    /// <summary>
    /// SCEP runs on an RSA key only. A root re-keyed from RSA to ECDSA was warned at planning, and
    /// from activation SCEP refuses it with the reason.
    /// </summary>
    [Fact]
    public async Task Scep_is_refused_once_the_root_is_rekeyed_from_rsa()
    {
        await using var world = await RekeyWorld.CreateAsync(rootAlgorithm: "RSA", rootSize: 3072);
        world.SetBaseUrl(world.Root);
        using (var db = world.W.World.OpenDb())
        {
            var scep = db.CaProtocolConfigs.FirstOrDefault(p => p.CaId == world.Root.Id && p.Protocol == "SCEP");
            if (scep == null)
                db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = world.Root.Id, Protocol = "SCEP", IsEnabled = true });
            else
                scep.IsEnabled = true;
            db.SaveChanges();
        }
        var plan = await world.Rekey().PlanAsync(world.Root.Id, "ECDSA", 384, 10, DateTime.UtcNow);
        Assert.Contains(plan.Advisories, a => a.Reason == CaRekeyService.ScepStopsAdvisory);
        await world.Rekey().StageAsync(world.Root.Id, plan.ToParameters(false, [CaRekeyService.ScepStopsAdvisory]), null, "tester");
        await world.Rekey().ActivateAsync(world.Root.Id, "tester");

        using var after = world.W.World.OpenDb();
        var service = new ModularCA.Core.Services.Scep.ScepService(after, new CaResolverService(after),
            ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<ModularCA.Shared.Interfaces.IProtocolAuditService>.Create(), null!,
            NullLogger<ModularCA.Core.Services.Scep.ScepService>.Instance, world.W.Signer);
        await Assert.ThrowsAsync<ModularCA.Shared.Enrollment.ProtocolIncompatibleException>(() => service.GetCaCertAsync(world.Ca(world.Root.Id).Label));
    }

    /// <summary>
    /// A client certificate issued under an earlier key of a re-keyed CA is refused while that CA
    /// is out of service: disabled, in a disabled space, or beneath a disabled CA. The earlier key's
    /// certificate is named by no CA row, so its standing comes from the CA it belongs to. It is
    /// refused at the gate that admits any trusted certificate, at sign-in and as a factor, and
    /// accepted again once the CA issues.
    /// </summary>
    [Theory]
    [InlineData("disabled")]
    [InlineData("space")]
    [InlineData("above")]
    public async Task A_client_certificate_under_an_earlier_key_is_refused_while_its_ca_is_out_of_service(string cause)
    {
        await using var world = await RekeyWorld.CreateAsync();
        world.SetBaseUrl(world.Issuing);
        var oldIssuing = world.Certificate(world.Issuing.CertificateId);
        var (oldRow, oldLeaf) = await world.LeafAsync(world.Issuing, "client-old-key");
        await world.StageAsync(world.Issuing, "ECDSA", 384, 2);
        await world.Rekey().ActivateAsync(world.Issuing.Id, "tester");
        var user = new UserEntity { Id = Guid.NewGuid(), Username = "old-key-holder" };
        var quietSpace = new SpaceEntity { Id = Guid.NewGuid(), Name = "Quiet Wing", Slug = "quiet-wing" };
        using (var db = world.W.World.OpenDb())
        {
            db.Users.Add(user);
            db.Spaces.Add(quietSpace);
            db.MtlsCredentials.Add(new MtlsCredentialEntity
            {
                UserId = user.Id, CertificateId = oldRow.CertificateId, SigningCaId = world.Issuing.Id,
                Thumbprint = Net(oldLeaf).GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256),
                SerialNumber = oldRow.SerialNumber, ExpiresAt = DateTime.UtcNow.AddYears(1),
            });
            db.SaveChanges();
        }
        async Task<(MtlsCredentialRefusal? Gate, MtlsCredentialRefusal SignIn, bool Factor)> StandingAsync()
        {
            using var db = world.W.World.OpenDb();
            var gate = await MtlsCredentialStatus.PresentedCertificateRefusalAsync(db, Net(oldLeaf), Net(oldIssuing));
            var match = await MtlsCredentialStatus.FindForAuthenticationAsync(db, Net(oldLeaf).GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256), null, DateTime.UtcNow);
            var factor = await db.MtlsCredentials.Where(await MtlsCredentialStatus.UsableAsync(db, DateTime.UtcNow)).AnyAsync(c => c.UserId == user.Id);
            return (gate, match.Refusal, factor);
        }
        void Set(bool outOfService)
        {
            using var db = world.W.World.OpenDb();
            switch (cause)
            {
                case "disabled": db.CertificateAuthorities.Single(c => c.Id == world.Issuing.Id).IsEnabled = !outOfService; break;
                case "space":
                    db.CertificateAuthorities.Single(c => c.Id == world.Issuing.Id).SpaceId = quietSpace.Id;
                    db.Spaces.Single(sp => sp.Id == quietSpace.Id).IsEnabled = !outOfService;
                    break;
                default: db.CertificateAuthorities.Single(c => c.Id == world.Root.Id).IsEnabled = !outOfService; break;
            }
            db.SaveChanges();
        }

        var good = await StandingAsync();
        Assert.True(Accepted(good.Gate));
        Assert.Equal(MtlsCredentialRefusal.None, good.SignIn);
        Assert.True(good.Factor);

        Set(outOfService: true);
        var refused = await StandingAsync();
        Assert.False(Accepted(refused.Gate));
        Assert.NotEqual(MtlsCredentialRefusal.None, refused.SignIn);
        Assert.False(refused.Factor);
        if (cause == "space")
            Assert.Equal(MtlsCredentialRefusal.IssuerSpaceDisabled, refused.Gate);

        Set(outOfService: false);
        var back = await StandingAsync();
        Assert.True(Accepted(back.Gate));
        Assert.Equal(MtlsCredentialRefusal.None, back.SignIn);
        Assert.True(back.Factor);
    }
}
