using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// The CA rows of the PQC Only enforcement matrix (<c>docs/plans/pqc-only-design.md</c>, section 3):
/// root and intermediate creation, ceremony initiation and execution, the per-CA signing profile
/// seeded at creation, CA certificate renewal and infrastructure reissue (decision D5), under the
/// four scopes, with classical and post-quantum keys and parents. A world of its own, so these rows
/// run beside those of <see cref="PqcOnlyEnforcementMatrixTests"/>.
/// </summary>
public sealed class PqcOnlyCaEnforcementMatrixTests(PqcOnlyMatrixFixture fixture) : IClassFixture<PqcOnlyMatrixFixture>
{
    private PqcOnlyWorld P => fixture.World;

    // ---- CA creation: root, intermediate, ceremony initiation and execution ---------------------

    /// <summary>Every scope with a key of each family a CA may hold.</summary>
    public static TheoryData<PqcScope, string, int> RootRows()
    {
        var data = new TheoryData<PqcScope, string, int>();
        foreach (var scope in Enum.GetValues<PqcScope>())
        {
            data.Add(scope, "ECDSA", 384);
            data.Add(scope, Pq.MlDsa65, 0);
            data.Add(scope, Pq.SlhDsa128F, 0);
            data.Add(scope, CompositeLane.MlDsa65EcdsaP384, 0);
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(RootRows))]
    public async Task A_root_in_a_scope_in_the_mode_must_have_a_post_quantum_key(PqcScope scope, string algorithm, int keySize)
    {
        P.SetMode(scope);
        var name = $"Root {Guid.NewGuid():N}"[..20];

        var refusal = await PqcOnlyWorld.RefusalOfAsync(() => P.CreateRootAsync(name, algorithm, keySize));

        P.SetMode(PqcScope.Off);
        var expected = PqcOnlyWorld.InMode(scope) && algorithm == "ECDSA" ? ErrorCodes.PqcOnlyKeyNotPostQuantum : null;
        Assert.Equal(expected, refusal);
        Assert.Equal(expected == null, P.W.Db.CertificateAuthorities.Any(c => c.Name == name));
    }

    /// <summary>Every scope with each parent root and a classical or a post-quantum key.</summary>
    public static TheoryData<PqcScope, bool, string> IntermediateRows()
    {
        var data = new TheoryData<PqcScope, bool, string>();
        foreach (var scope in Enum.GetValues<PqcScope>())
            foreach (var parentIsPostQuantum in new[] { true, false })
                foreach (var algorithm in new[] { "ECDSA", Pq.MlDsa65 })
                    data.Add(scope, parentIsPostQuantum, algorithm);
        return data;
    }

    [Theory]
    [MemberData(nameof(IntermediateRows))]
    public async Task An_intermediate_in_a_scope_in_the_mode_needs_a_post_quantum_key_and_parent(PqcScope scope, bool parentIsPostQuantum, string algorithm)
    {
        P.SetMode(scope);
        var name = $"Sub {Guid.NewGuid():N}"[..20];
        var parent = parentIsPostQuantum ? P.PqRoot : P.ClassicalRoot;

        var refusal = await PqcOnlyWorld.RefusalOfAsync(() => P.CreateIntermediateAsync(parent, name, algorithm, algorithm == "ECDSA" ? 256 : 0));

        P.SetMode(PqcScope.Off);
        string? expected = !PqcOnlyWorld.InMode(scope) ? null
            : algorithm == "ECDSA" ? ErrorCodes.PqcOnlyKeyNotPostQuantum
            : parentIsPostQuantum ? null : ErrorCodes.PqcOnlyChainNotPostQuantum;
        Assert.Equal(expected, refusal);
        Assert.Equal(expected == null, P.W.Db.CertificateAuthorities.Any(c => c.Name == name));
    }

    [Fact]
    public async Task An_intermediate_is_judged_in_its_own_space_and_in_its_parents()
    {
        P.SetMode(PqcScope.Off);
        var otherRoot = await P.CreateRootAsync($"Other Root {Guid.NewGuid():N}"[..20], "ECDSA", 384, P.OtherSpace);

        // This space on, the parent's space off: a post-quantum key under a classical parent of another space.
        P.SetMode(PqcScope.ThisSpace);
        Assert.Equal(ErrorCodes.PqcOnlyChainNotPostQuantum,
            await PqcOnlyWorld.RefusalOfAsync(() => P.CreateIntermediateAsync(otherRoot, $"Cross A {Guid.NewGuid():N}"[..20], Pq.MlDsa65, 0)));

        // The parent's space on, this space off: the new certificate is signed by a CA of a scope in the mode.
        P.SetMode(PqcScope.OtherSpace);
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum,
            await PqcOnlyWorld.RefusalOfAsync(() => P.CreateIntermediateAsync(otherRoot, $"Cross B {Guid.NewGuid():N}"[..20], "ECDSA", 256)));

        P.SetMode(PqcScope.Off);
        Assert.Null(await PqcOnlyWorld.RefusalOfAsync(() => P.CreateIntermediateAsync(otherRoot, $"Cross C {Guid.NewGuid():N}"[..20], "ECDSA", 256)));
    }

    [Fact]
    public async Task Issuance_of_a_ca_certificate_asks_the_new_cas_space_as_well_as_the_issuers()
    {
        P.SetMode(PqcScope.Off);
        var otherRoot = await P.CreateRootAsync($"Pipeline {Guid.NewGuid():N}"[..20], "ECDSA", 384, P.OtherSpace);
        var signing = P.SigningProfileOf(otherRoot);
        var caProfile = P.W.Db.CertProfiles.Single(p => p.IsCaProfile && p.Name == SystemCertProfiles.MainCa).Id;
        async Task<Guid> RequestAsync() => (await P.Requests.GenerateInfrastructureCsrAsync(
            $"CN=Pipeline Sub {Guid.NewGuid():N}"[..28], "ECDSA", 256, caProfile, signing.Id)).csrId;
        var told = await RequestAsync();
        var untold = await RequestAsync();
        P.SetMode(PqcScope.ThisSpace);

        var refusal = await PqcOnlyWorld.RefusalOfAsync(
            () => P.W.Issuance.IssueCaCertificateAsync(told, null, DateTime.UtcNow.AddYears(1), P.ThisSpace));
        // Not told the new CA's space, issuance asks the issuer's alone and passes the guard; the
        // signer then refuses a CA certificate over a key no ceremony generated, as it always has.
        var passedTheGuard = await Assert.ThrowsAsync<ModularCA.Shared.Signing.SigningRefusedException>(
            () => P.W.Issuance.IssueCaCertificateAsync(untold, null, DateTime.UtcNow.AddYears(1)));

        P.SetMode(PqcScope.Off);
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, refusal);
        Assert.Contains("cA=TRUE", passedTheGuard.Message);
    }

    [Theory]
    [InlineData(PqcScope.ThisSpace, "ECDSA", 384, false, ErrorCodes.PqcOnlyKeyNotPostQuantum)]
    [InlineData(PqcScope.Instance, Pq.MlDsa65, 0, false, ErrorCodes.PqcOnlyChainNotPostQuantum)]
    [InlineData(PqcScope.ThisSpace, Pq.MlDsa65, 0, true, null)]
    [InlineData(PqcScope.Instance, Pq.MlDsa65, 0, null, null)]
    [InlineData(PqcScope.Off, "ECDSA", 384, false, null)]
    [InlineData(PqcScope.OtherSpace, "ECDSA", 384, null, null)]
    public async Task Ceremony_initiation_refuses_what_execution_would(PqcScope scope, string algorithm, int keySize, bool? parentIsPostQuantum, string? expected)
    {
        P.SetMode(scope);
        var parameters = new KeyCeremonyParameters
        {
            SubjectCN = $"Ceremony {Guid.NewGuid():N}"[..20], KeyAlgorithm = algorithm, KeySize = keySize, SpaceId = P.ThisSpace,
            ParentCaId = parentIsPostQuantum switch { true => P.PqRoot.Id, false => P.ClassicalRoot.Id, null => null },
        };

        var result = await RefuseCaCreationParametersAsync(P.W.Creation, parameters);

        P.SetMode(PqcScope.Off);
        if (expected == null)
        {
            Assert.Null(result);
            return;
        }
        var refused = Assert.IsType<BadRequestObjectResult>(result);
        var body = JsonSerializer.Serialize(refused.Value);
        Assert.Contains(expected, body);
        Assert.Contains("[PqcOnly]", body);
    }

    [Fact]
    public async Task A_ceremony_approved_before_the_mode_is_refused_at_execution_and_creates_nothing()
    {
        P.SetMode(PqcScope.Off);
        var name = $"Approved {Guid.NewGuid():N}"[..20];
        Assert.Null(await RefuseCaCreationParametersAsync(P.W.Creation,
            new KeyCeremonyParameters { SubjectCN = name, KeyAlgorithm = "ECDSA", KeySize = 384, SpaceId = P.ThisSpace }));
        P.SetMode(PqcScope.ThisSpace);

        var refusal = await PqcOnlyWorld.RefusalOfAsync(() => P.W.Creation.CreateRootAsync(name, "Example Lab", null, null, null, "US",
            "ECDSA", 384, 10, null, P.ThisSpace, ceremonyId: Guid.NewGuid()));

        P.SetMode(PqcScope.Off);
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, refusal);
        Assert.DoesNotContain(P.W.Db.CertificateAuthorities, c => c.Name == name);
    }

    [Theory]
    [InlineData(PqcScope.ThisSpace, true)]
    [InlineData(PqcScope.Instance, true)]
    [InlineData(PqcScope.Off, false)]
    [InlineData(PqcScope.OtherSpace, false)]
    public async Task A_new_cas_own_signing_profile_is_seeded_narrowed_in_the_mode(PqcScope scope, bool narrowed)
    {
        P.SetMode(scope);
        var ca = await P.CreateRootAsync($"Seeded {Guid.NewGuid():N}"[..20], Pq.MlDsa65, 0);
        P.SetMode(PqcScope.Off);

        var allowed = JsonSerializer.Deserialize<List<string>>(P.SigningProfileOf(ca).AllowedAlgorithms!)!;
        Assert.Equal(narrowed ? PqcOnlyPolicy.Narrow(KeyAlgorithmPolicy.SeededKeyAlgorithms) : KeyAlgorithmPolicy.SeededKeyAlgorithms, allowed);
        Assert.Equal(!narrowed, allowed.Contains("ECDSA"));
    }

    // ---- CA renewal and infrastructure reissue (decision D5) -----------------------------------

    /// <summary>The four CAs of the world, by what their renewal comes to in a scope in the mode.</summary>
    public static TheoryData<PqcScope, string> RenewalRows()
    {
        var data = new TheoryData<PqcScope, string>();
        foreach (var scope in Enum.GetValues<PqcScope>())
            foreach (var ca in new[] { "PqRoot", "PqIssuing", "ClassicalRoot", "PqUnderClassical" })
                data.Add(scope, ca);
        return data;
    }

    private CertificateAuthorityEntity CaNamed(string which) => which switch
    {
        "PqRoot" => P.PqRoot,
        "PqIssuing" => P.PqIssuing,
        "ClassicalRoot" => P.ClassicalRoot,
        _ => P.PqUnderClassical,
    };

    private CaCertificateRenewalService Renewal() => new(P.W.Db, P.W.Signer,
        InstanceCeremonyEndpointTests.Fake<IKeystoreCertificates>.Create(), InstanceCeremonyEndpointTests.Fake<ICaServiceUrlService>.Create(),
        InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(), NullLogger<CaCertificateRenewalService>.Instance);

    [Theory]
    [MemberData(nameof(RenewalRows))]
    public async Task A_classical_ca_or_chain_in_the_mode_is_not_renewed(PqcScope scope, string which)
    {
        P.SetMode(scope);
        var ca = CaNamed(which);

        var refusal = await PqcOnlyWorld.RefusalOfAsync(() => Renewal().PlanAsync(ca.Id, 30, DateTime.UtcNow));

        P.SetMode(PqcScope.Off);
        string? expected = !PqcOnlyWorld.InMode(scope) ? null : which switch
        {
            "ClassicalRoot" => ErrorCodes.PqcOnlyKeyNotPostQuantum,
            "PqUnderClassical" => ErrorCodes.PqcOnlyChainNotPostQuantum,
            _ => null,
        };
        Assert.Equal(expected, refusal);
    }

    [Fact]
    public async Task A_renewal_planned_before_the_mode_is_refused_when_it_is_made()
    {
        P.SetMode(PqcScope.Off);
        var plan = await Renewal().PlanAsync(P.ClassicalRoot.Id, 30, DateTime.UtcNow);
        P.SetMode(PqcScope.Instance);
        var certificates = P.W.Db.Certificates.Count();

        var refusal = await PqcOnlyWorld.RefusalOfAsync(() => Renewal().RenewAsync(P.ClassicalRoot.Id, plan.NotAfter, null, "alice"));

        P.SetMode(PqcScope.Off);
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, refusal);
        Assert.Equal(certificates, P.W.Db.Certificates.Count());
    }

    [Fact]
    public async Task The_system_signing_ca_is_outside_the_mode()
    {
        var classical = P.ClassicalRoot;
        var systemSigningCa = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = "System Signing CA", Label = "system-signing-ca", SpaceId = null, CertificateId = classical.CertificateId,
        };
        P.SetMode(PqcScope.Instance);
        var guard = new PqcOnlyGuard(P.W.Db);

        await guard.EnsureCaRenewalAsync(systemSigningCa, P.CertificateRowOf(classical), null, null);
        await guard.EnsureInfrastructureReissueAsync(systemSigningCa, P.CertificateRowOf(classical));
        var refusal = await PqcOnlyWorld.RefusalOfAsync(() => guard.EnsureCaRenewalAsync(classical, P.CertificateRowOf(classical), null, null));

        P.SetMode(PqcScope.Off);
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, refusal);
    }

    [Theory]
    [InlineData(PqcScope.ThisSpace, "ClassicalRoot", ErrorCodes.PqcOnlyKeyNotPostQuantum)]
    [InlineData(PqcScope.Instance, "PqUnderClassical", ErrorCodes.PqcOnlyChainNotPostQuantum)]
    [InlineData(PqcScope.ThisSpace, "PqIssuing", null)]
    [InlineData(PqcScope.Off, "ClassicalRoot", null)]
    [InlineData(PqcScope.OtherSpace, "PqUnderClassical", null)]
    public async Task A_classical_ca_or_chain_in_the_mode_reissues_no_responder(PqcScope scope, string which, string? expected)
    {
        P.SetMode(scope);
        var ca = CaNamed(which);
        var responder = P.W.Db.CertificateAuthorities.Single(c => c.Id == ca.Id).OcspResponderCertificateId;

        var refusal = await PqcOnlyWorld.RefusalOfAsync(() => P.W.Creation.ReissueInfrastructureCertsAsync(ca.Id, reissueOcsp: true, reissueTsa: false));

        P.SetMode(PqcScope.Off);
        Assert.Equal(expected, refusal);
        Assert.Equal(expected != null, responder == P.W.Db.CertificateAuthorities.Single(c => c.Id == ca.Id).OcspResponderCertificateId);
    }

    // ---- Helpers --------------------------------------------------------------------------------

    /// <summary>AdminKeyCeremonyController.RefuseCaCreationParametersAsync, which the API assembly keeps internal.</summary>
    private static async Task<IActionResult?> RefuseCaCreationParametersAsync(CaCreationService creation, KeyCeremonyParameters parameters)
    {
        var method = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminKeyCeremonyController")
            .GetMethod("RefuseCaCreationParametersAsync", BindingFlags.Static | BindingFlags.NonPublic)!;
        return await (Task<IActionResult?>)method.Invoke(null, [creation, parameters])!;
    }
}
