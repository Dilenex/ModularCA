using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Est;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Tests.Api;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Cms;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// "A disabled CA stops issuing, but continues responding and revoking through the protocols it
/// has enabled", and it cascades to the CAs it issued: the state is computed from the hierarchy
/// (<see cref="CaServiceRule"/>, <see cref="CaServiceMap"/>), never stored. Issuance, a new CA and
/// a re-key beneath a CA out of service are refused; its CA certificates are still served; and its
/// own OCSP responder certificate is the one certificate it still signs.
/// </summary>
public sealed class CaServiceCascadeTests
{
    private static SpaceEntity Space(ModularCADbContext db, string name, bool enabled = true)
    {
        var space = new SpaceEntity { Id = Guid.NewGuid(), Name = name, Slug = name.ToLowerInvariant(), IsEnabled = enabled };
        db.Spaces.Add(space);
        db.SaveChanges();
        return space;
    }

    private static CertificateAuthorityEntity Ca(ModularCADbContext db, string name, CertificateAuthorityEntity? parent = null, Guid? space = null, bool enabled = true)
    {
        var ca = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = name, Label = name.ToLowerInvariant(), Type = parent == null ? "Root" : "Intermediate",
            ParentCaId = parent?.Id, SpaceId = space, IsEnabled = enabled,
        };
        db.CertificateAuthorities.Add(ca);
        db.SaveChanges();
        return ca;
    }

    private static void SetEnabled(ModularCADbContext db, CertificateAuthorityEntity ca, bool enabled)
    {
        db.CertificateAuthorities.Single(c => c.Id == ca.Id).IsEnabled = enabled;
        db.SaveChanges();
    }

    [Fact]
    public async Task Disabling_a_root_stops_the_cas_beneath_it_and_enabling_it_brings_them_back_as_they_were()
    {
        using var db = InMemoryDbContextFactory.Create();
        var root = Ca(db, "Root");
        var child = Ca(db, "Child", root);
        var grandchild = Ca(db, "Grandchild", child);
        var sibling = Ca(db, "Sibling");

        SetEnabled(db, root, false);
        var status = await CaServiceRule.StatusAsync(db, db.CertificateAuthorities.Single(c => c.Id == grandchild.Id));
        Assert.Equal(CaServiceCause.ParentDisabled, status.Cause);
        Assert.Equal("Root", status.CauseCaName);
        Assert.Equal("Not issuing: Root is disabled.", status.Sentence());
        Assert.True(await CaServiceRule.OutOfServiceAsync(db, db.CertificateAuthorities.Single(c => c.Id == child.Id)));
        Assert.False(await CaServiceRule.OutOfServiceAsync(db, db.CertificateAuthorities.Single(c => c.Id == sibling.Id)));
        // Nothing beneath is written: the children keep their own setting.
        Assert.True(db.CertificateAuthorities.Single(c => c.Id == child.Id).IsEnabled);
        Assert.True(db.CertificateAuthorities.Single(c => c.Id == grandchild.Id).IsEnabled);

        SetEnabled(db, root, true);
        Assert.False(await CaServiceRule.OutOfServiceAsync(db, db.CertificateAuthorities.Single(c => c.Id == grandchild.Id)));
    }

    [Fact]
    public async Task A_ca_disabled_on_its_own_stays_disabled_and_names_itself_before_its_parent()
    {
        using var db = InMemoryDbContextFactory.Create();
        var root = Ca(db, "Root", enabled: false);
        var child = Ca(db, "Child", root, enabled: false);

        Assert.Equal(CaServiceCause.Disabled, (await CaServiceRule.StatusAsync(db, child)).Cause);
        SetEnabled(db, root, true);
        Assert.Equal("Not issuing: this CA is disabled.", (await CaServiceRule.StatusAsync(db, db.CertificateAuthorities.Single(c => c.Id == child.Id))).Sentence());
    }

    [Fact]
    public async Task A_parent_in_a_disabled_space_stops_a_child_in_another_space_and_the_count_says_so()
    {
        using var db = InMemoryDbContextFactory.Create();
        var branch = Space(db, "Branch", enabled: false);
        var other = Space(db, "Other");
        var root = Ca(db, "Branch Root", space: branch.Id);
        var child = Ca(db, "Other Issuing", root, space: other.Id);
        Ca(db, "Branch Issuing", root, space: branch.Id);

        var status = await CaServiceRule.StatusAsync(db, child);
        Assert.Equal(CaServiceCause.ParentSpaceDisabled, status.Cause);
        Assert.Equal("Not issuing: Branch Root is in the disabled space Branch.", status.Sentence());
        Assert.Equal("Not issuing: a CA above it is disabled.", status.Sentence(causeVisible: false));
        Assert.Equal(CaServiceCause.SpaceDisabled, (await CaServiceRule.StatusAsync(db, root)).Cause);

        db.Spaces.Single(s => s.Id == branch.Id).IsEnabled = true;
        db.SaveChanges();
        var map = await CaServiceMap.LoadAsync(db);
        Assert.Equal(2, map.InServiceBeneath(root.Id));
        // Disabling Branch stops one CA outside it: Other Issuing.
        Assert.Equal(1, map.InServiceElsewhereBeneath(branch.Id));
    }

    [Fact]
    public async Task The_reader_who_may_not_see_the_parents_space_is_not_told_its_name()
    {
        using var db = InMemoryDbContextFactory.Create();
        var hidden = Space(db, "Hidden");
        var mine = Space(db, "Mine");
        var root = Ca(db, "Hidden Root", space: hidden.Id, enabled: false);
        var child = Ca(db, "My Issuing", root, space: mine.Id);

        var map = await CaServiceMap.LoadAsync(db);
        Assert.Equal("Not issuing: a CA above it is disabled.", map.SentenceFor(child, id => id == mine.Id));
        Assert.Equal("Not issuing: Hidden Root is disabled.", map.SentenceFor(child, _ => true));
        Assert.Equal("Not issuing: a CA above it is disabled.", await CaServiceRule.SentenceAsync(db, child, id => id == mine.Id));
        Assert.Equal("Not issuing: Hidden Root is disabled.", await CaServiceRule.SentenceAsync(db, child, _ => true));
    }

    [Fact]
    public async Task A_disabled_space_is_named_only_to_a_reader_who_may_see_it()
    {
        using var db = InMemoryDbContextFactory.Create();
        var off = Space(db, "Quiet Branch", enabled: false);
        var root = Ca(db, "Branch Root", space: off.Id);

        Assert.Equal("Not issuing: its space Quiet Branch is disabled.", await CaServiceRule.SentenceAsync(db, root, _ => true));
        Assert.Equal("Not issuing: the space that holds it is disabled.", await CaServiceRule.SentenceAsync(db, root, _ => false));
    }

    [Fact]
    public async Task A_deleted_parent_stops_its_child_and_a_cycle_ends_the_walk()
    {
        using var db = InMemoryDbContextFactory.Create();
        var root = Ca(db, "Root");
        var child = Ca(db, "Child", root);
        db.CertificateAuthorities.Single(c => c.Id == root.Id).IsDeleted = true;
        db.SaveChanges();
        var status = await CaServiceRule.StatusAsync(db, child);
        Assert.True(status.OutOfService);
        Assert.Equal(CaServiceCause.ParentDeleted, status.Cause);
        // A deleted parent is never said to be disabled, nor named.
        Assert.Equal("Not issuing: its parent CA was deleted.", status.Sentence());
        var grandchild = Ca(db, "Grandchild", child);
        Assert.Equal("Not issuing: a CA above it was deleted.", (await CaServiceRule.StatusAsync(db, grandchild)).Sentence());

        var a = Ca(db, "A");
        var b = Ca(db, "B", a);
        db.CertificateAuthorities.Single(c => c.Id == a.Id).ParentCaId = b.Id;
        db.SaveChanges();
        Assert.False(await CaServiceRule.OutOfServiceAsync(db, db.CertificateAuthorities.Single(c => c.Id == b.Id)));
    }

    // ---- issuance through the real services ------------------------------------------------

    private static void Disable(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, bool enabled = false)
    {
        w.Db.CertificateAuthorities.Single(c => c.Id == ca.Id).IsEnabled = enabled;
        w.Db.SaveChanges();
    }

    /// <summary>Switches OCSP on or off for the instance (its feature flag).</summary>
    internal static void InstanceOcsp(ModularCADbContext db, bool on)
    {
        var name = ModularCA.Shared.Enrollment.ProtocolCompatibility.FeatureFlagName("OCSP");
        var row = db.FeatureFlags.FirstOrDefault(f => f.Name == name);
        if (row == null)
            db.FeatureFlags.Add(new FeatureFlagEntity { Name = name, Enabled = on });
        else
            row.Enabled = on;
        db.SaveChanges();
    }

    private static void OcspSwitch(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, bool on)
    {
        var row = w.Db.CaProtocolConfigs.FirstOrDefault(p => p.CaId == ca.Id && p.Protocol == "OCSP");
        if (row == null)
            w.Db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "OCSP", IsEnabled = on });
        else
            row.IsEnabled = on;
        w.Db.SaveChanges();
    }

    [Fact]
    public async Task A_leaf_beneath_a_disabled_root_is_refused_and_issues_again_once_the_root_is_enabled()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Cascade Root", null, null);
        var issuing = await w.CreateIntermediateAsync(root, "Cascade Issuing", null, null);

        Disable(w, root);
        var refusal = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.IssueLeafAsync(issuing, "CN=leaf.example.test", ["DNS:leaf.example.test"]));
        Assert.Equal(ErrorCodes.IssuingCaDisabled, refusal.Code);
        // The refusal reaches whoever asked, inside the fence or not: it names no CA above.
        Assert.DoesNotContain("Cascade Root", refusal.Message);
        Assert.Contains("a CA above it is disabled", refusal.Message);

        Disable(w, root, enabled: true);
        var issued = await w.IssueLeafAsync(issuing, "CN=leaf2.example.test", ["DNS:leaf2.example.test"]);
        Assert.False(string.IsNullOrEmpty(issued.Pem));
    }

    [Fact]
    public async Task A_new_ca_beneath_a_ca_stopped_from_above_is_refused()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Upper Root", null, null);
        var issuing = await w.CreateIntermediateAsync(root, "Middle", null, null);

        Disable(w, root);
        var refusal = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.CreateIntermediateAsync(issuing, "Lower", null, null));
        Assert.Equal(ErrorCodes.IssuingCaDisabled, refusal.Code);
    }

    [Fact]
    public async Task Est_cacerts_answers_at_a_ca_beneath_a_disabled_root()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Est Root", null, null);
        var issuing = await w.CreateIntermediateAsync(root, "Est Issuing", null, null);
        Disable(w, root);

        using var db = w.World.OpenDb();
        var est = new EstService(db, w.World.Keystore, new CaResolverService(db), null!, null!,
            new StubSecurityPolicyService(new SecurityPolicyEntity()), null!, NullLogger<EstService>.Instance);
        var bundle = new CmsSignedData(await est.GetCaCertsAsync(issuing.Label)).GetCertificates().EnumerateMatches(null);

        Assert.NotEmpty(bundle);
    }

    /// <summary>
    /// A disabled CA still signs CRLs and OCSP answers, so its HSM key is loaded at start; a
    /// deleted CA's is not.
    /// </summary>
    [Fact]
    public async Task The_hsm_keys_loaded_at_start_include_a_disabled_ca_and_leave_out_a_deleted_one()
    {
        using var db = InMemoryDbContextFactory.Create();
        var enabled = Ca(db, "Hsm On");
        var disabled = Ca(db, "Hsm Off", enabled: false);
        var deleted = Ca(db, "Hsm Gone");
        var software = Ca(db, "Soft");
        foreach (var ca in new[] { enabled, disabled, deleted })
            ca.KeyStorageType = "Pkcs11";
        deleted.IsDeleted = true;
        db.SaveChanges();

        var ids = await ModularCA.Keystore.Utils.StartupKeystoreLoader.HsmCas(db).Select(c => c.Id).ToListAsync();

        Assert.Contains(enabled.Id, ids);
        Assert.Contains(disabled.Id, ids);
        Assert.DoesNotContain(deleted.Id, ids);
        Assert.DoesNotContain(software.Id, ids);
    }

    /// <summary>The CRL deadline counts a disabled CA, which still publishes CRLs, and not a deleted one.</summary>
    [Fact]
    public async Task The_crl_deadline_counts_a_disabled_ca_and_not_a_deleted_one()
    {
        using var db = InMemoryDbContextFactory.Create();
        DateTime Crl(CertificateAuthorityEntity ca, int hours)
        {
            var cert = new CertificateEntity { CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N"), SubjectDN = $"CN={ca.Name}", Issuer = $"CN={ca.Name}", IsCA = true, Pem = "x" };
            db.Certificates.Add(cert);
            ca.CertificateId = cert.CertificateId;
            var task = new CrlConfigurationEntity { Name = ca.Name, CaCertificateId = cert.CertificateId, UpdateInterval = "0 */6 * * *" };
            db.CrlConfigurations.Add(task);
            var next = DateTime.UtcNow.AddHours(hours);
            db.Crls.Add(new CrlEntity { Id = Guid.NewGuid(), IssuerName = ca.Name, CrlNumber = 1, TaskId = task.TaskId, ThisUpdate = DateTime.UtcNow, NextUpdate = next });
            return next;
        }
        Crl(Ca(db, "Late"), 48);
        var disabledNext = Crl(Ca(db, "Resting", enabled: false), 24);
        var gone = Ca(db, "Gone");
        Crl(gone, 2);
        gone.IsDeleted = true;
        db.SaveChanges();

        var earliest = await CrlDeadline.EarliestNextUpdateAsync(db);

        Assert.NotNull(earliest);
        Assert.True(Math.Abs((earliest!.Value - disabledNext).TotalSeconds) < 1);
    }

    // ---- the one exception: the CA's own OCSP responder ------------------------------------

    [Fact]
    public async Task A_disabled_ca_reissues_its_own_ocsp_responder_and_the_result_carries_the_exception()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Off Root", null, null);
        InstanceOcsp(w.Db, true);
        var before = w.Db.CertificateAuthorities.Single(c => c.Id == root.Id).OcspResponderCertificateId;
        Disable(w, root);

        var result = await w.Creation.ReissueInfrastructureCertsAsync(root.Id, reissueOcsp: true, reissueTsa: false);

        Assert.NotNull(result.NewOcspResponderSerial);
        Assert.NotNull(result.OutOfServiceException);
        Assert.Contains(CaServiceRule.OwnOcspResponderException, result.OutOfServiceException);
        Assert.Contains("this CA is disabled", result.OutOfServiceException);
        Assert.NotEqual(before, w.Db.CertificateAuthorities.Single(c => c.Id == root.Id).OcspResponderCertificateId);
    }

    [Fact]
    public async Task A_ca_beneath_a_disabled_parent_reissues_its_own_ocsp_responder()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Parent Root", null, null);
        InstanceOcsp(w.Db, true);
        var issuing = await w.CreateIntermediateAsync(root, "Held Issuing", null, null);
        Disable(w, root);

        var result = await w.Creation.ReissueInfrastructureCertsAsync(issuing.Id, reissueOcsp: true, reissueTsa: false);

        Assert.NotNull(result.NewOcspResponderSerial);
        // The audit names the CA above; a refusal would not.
        Assert.Contains("Parent Root", result.OutOfServiceException);
        var tsa = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.Creation.ReissueInfrastructureCertsAsync(issuing.Id, reissueOcsp: false, reissueTsa: true));
        Assert.DoesNotContain("Parent Root", tsa.Message);
    }

    [Fact]
    public async Task With_ocsp_off_for_the_instance_a_ca_out_of_service_does_not_reissue_its_responder()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Silent Root", null, null);
        var before = w.Db.CertificateAuthorities.Single(c => c.Id == root.Id).OcspResponderCertificateId;
        InstanceOcsp(w.Db, false);
        Disable(w, root);

        var refusal = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.Creation.ReissueInfrastructureCertsAsync(root.Id, reissueOcsp: true, reissueTsa: false));

        Assert.Equal(ErrorCodes.IssuingCaDisabled, refusal.Code);
        Assert.Contains("switched off for the instance", refusal.Message);
        Assert.Equal(before, w.Db.CertificateAuthorities.Single(c => c.Id == root.Id).OcspResponderCertificateId);
    }

    [Fact]
    public async Task A_ca_in_a_disabled_space_reissues_its_own_ocsp_responder()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Spaced Root", null, null);
        InstanceOcsp(w.Db, true);
        w.Db.Spaces.Single(s => s.Id == w.SpaceId).IsEnabled = false;
        w.Db.SaveChanges();

        var result = await w.Creation.ReissueInfrastructureCertsAsync(root.Id, reissueOcsp: true, reissueTsa: false);

        Assert.NotNull(result.NewOcspResponderSerial);
        Assert.NotNull(result.OutOfServiceException);
    }

    [Fact]
    public async Task A_ca_out_of_service_signs_nothing_else_a_leaf_a_timestamp_signer_or_a_cmp_signer()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Strict Root", null, null);
        var issuing = await w.CreateIntermediateAsync(root, "Strict Issuing", null, null);
        Disable(w, root);

        var leaf = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.IssueLeafAsync(issuing, "CN=x.example.test", ["DNS:x.example.test"]));
        Assert.Equal(ErrorCodes.IssuingCaDisabled, leaf.Code);
        var tsa = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.Creation.ReissueInfrastructureCertsAsync(issuing.Id, reissueOcsp: false, reissueTsa: true));
        Assert.Equal(ErrorCodes.IssuingCaDisabled, tsa.Code);
        await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.Creation.ReissueInfrastructureCertsAsync(issuing.Id, reissueOcsp: true, reissueTsa: false, reissueCmpSigner: true));
    }

    [Fact]
    public async Task With_ocsp_switched_off_a_ca_out_of_service_does_not_reissue_its_responder()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Quiet Root", null, null);
        InstanceOcsp(w.Db, true);
        OcspSwitch(w, root, on: false);
        Disable(w, root);

        var refusal = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.Creation.ReissueInfrastructureCertsAsync(root.Id, reissueOcsp: true, reissueTsa: false));
        Assert.Equal(ErrorCodes.IssuingCaDisabled, refusal.Code);
        Assert.Contains("OCSP is switched off", refusal.Message);
    }

    [Fact]
    public async Task The_exception_admits_only_the_cas_own_responder_request_for_the_ocsp_role()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Exact Root", null, null);
        InstanceOcsp(w.Db, true);
        Disable(w, root);
        var ca = w.Db.CertificateAuthorities.Single(c => c.Id == root.Id);
        var signing = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId).Id;
        var ocspProfile = (await InfrastructureCertProfiles.ResolveAsync(w.Db, InfrastructureCertProfiles.ChosenId(ca, InfrastructureCertProfiles.OcspResponder), InfrastructureCertProfiles.OcspResponder))!.Id;
        var tsaProfile = (await InfrastructureCertProfiles.ResolveAsync(w.Db, InfrastructureCertProfiles.ChosenId(ca, InfrastructureCertProfiles.Tsa), InfrastructureCertProfiles.Tsa))!.Id;
        var caCertId = ca.CertificateId!.Value;
        var caCert = ModularCA.Shared.Utils.CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == caCertId).Pem);
        var responderSubject = CaCreationService.ServiceSubject(caCert, InfrastructureCertProfiles.OcspResponder);
        var tsaSubject = CaCreationService.ServiceSubject(caCert, InfrastructureCertProfiles.Tsa);
        const string Ocsp = "ocspResponder";

        CertRequestEntity Request(Guid profile, bool infrastructure = true, string? subject = null, string sans = "[]", Guid? signingProfile = null) => new()
        {
            CertProfileId = profile, SigningProfileId = signingProfile ?? signing, IsInfrastructureCert = infrastructure,
            Subject = subject ?? responderSubject, SubjectAlternativeNames = sans,
        };
        Task<bool> Admits(CertRequestEntity request, string? role = Ocsp) => CaServiceRule.OwnOcspResponderExceptionAsync(w.Db, caCertId, caCert, request, role);

        Assert.True(await Admits(Request(ocspProfile)));
        Assert.False(await Admits(Request(ocspProfile), role: null));
        Assert.False(await Admits(Request(ocspProfile), role: "tsa"));
        Assert.False(await Admits(Request(ocspProfile, infrastructure: false)));
        Assert.False(await Admits(Request(tsaProfile)));
        Assert.False(await Admits(Request(w.LeafProfileId)));
        Assert.False(await Admits(Request(ocspProfile, signingProfile: Guid.NewGuid())));
        Assert.False(await Admits(Request(ocspProfile, subject: "CN=someone.example.test")));
        Assert.False(await Admits(Request(ocspProfile, subject: tsaSubject)));
        Assert.False(await Admits(Request(ocspProfile, sans: "[\"DNS:someone.example.test\"]")));
        var overridden = Request(ocspProfile);
        overridden.SubjectOverrides = "{\"CN\":\"someone.example.test\"}";
        Assert.False(await Admits(overridden));
        overridden = Request(ocspProfile);
        overridden.SanOverrides = "[\"DNS:someone.example.test\"]";
        Assert.False(await Admits(overridden));
        overridden = Request(ocspProfile);
        (overridden.SubjectOverrides, overridden.SanOverrides) = ("{}", "[]");
        Assert.True(await Admits(overridden));

        // One profile named for both the OCSP responder and the timestamp signer lets no timestamp request through.
        ca.TsaCertProfileId = ocspProfile;
        w.Db.SaveChanges();
        Assert.False(await Admits(Request(ocspProfile, subject: tsaSubject), role: "tsa"));
        Assert.False(await Admits(Request(ocspProfile, subject: tsaSubject)));

        // Off for the instance, no exception.
        InstanceOcsp(w.Db, false);
        Assert.False(await Admits(Request(ocspProfile)));
        InstanceOcsp(w.Db, true);

        // A CA in service needs no exception, and is given none.
        Disable(w, root, enabled: true);
        Assert.False(await Admits(Request(ocspProfile)));
    }

    [Fact]
    public async Task A_responder_profile_that_lists_more_than_ocsp_signing_is_not_admitted()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Broad Root", null, null);
        InstanceOcsp(w.Db, true);
        var ca = w.Db.CertificateAuthorities.Single(c => c.Id == root.Id);
        var seeded = (await InfrastructureCertProfiles.ResolveAsync(w.Db, null, InfrastructureCertProfiles.OcspResponder))!;
        var broad = new CertProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Broad Responder", KeyUsages = seeded.KeyUsages,
            ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.9\",\"1.3.6.1.5.5.7.3.8\"]",
            AllowedKeyAlgorithms = seeded.AllowedKeyAlgorithms, AllowedKeySizes = seeded.AllowedKeySizes,
            AllowedSignatureAlgorithms = seeded.AllowedSignatureAlgorithms, ValidityPeriodMin = seeded.ValidityPeriodMin, ValidityPeriodMax = seeded.ValidityPeriodMax,
        };
        w.Db.CertProfiles.Add(broad);
        ca.OcspResponderCertProfileId = broad.Id;
        w.Db.SaveChanges();
        Disable(w, root);

        await Assert.ThrowsAnyAsync<Exception>(() => w.Creation.ReissueInfrastructureCertsAsync(root.Id, reissueOcsp: true, reissueTsa: false));

        Assert.True(CaServiceRule.OnlyOcspSigning("[\"1.3.6.1.5.5.7.3.9\"]"));
        Assert.True(CaServiceRule.OnlyOcspSigning("[\"OCSPSigning\"]"));
        Assert.False(CaServiceRule.OnlyOcspSigning(broad.ExtendedKeyUsages));
        Assert.False(CaServiceRule.OnlyOcspSigning("[]"));
        Assert.False(CaServiceRule.OnlyOcspSigning("not json"));
    }

    // ---- the API -----------------------------------------------------------------------------

    [Fact]
    public async Task Disabling_a_ca_answers_and_audits_how_many_cas_beneath_it_stop_issuing_and_the_list_says_why()
    {
        var w = new SpaceIsolationMatrixTests.World();
        var audit = new RecordingAuditService();
        w.Services[typeof(IAuditService)] = audit;
        var parent = w.Db.CertificateAuthorities.Single(c => c.Id == w.A.CaId);
        CertificateAuthorityEntity Child(string name, Guid parentId, Guid? space, bool enabled = true)
        {
            var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = name, Label = name, Type = "Intermediate", ParentCaId = parentId, SpaceId = space, IsEnabled = enabled };
            w.Db.CertificateAuthorities.Add(ca);
            w.Db.SaveChanges();
            return ca;
        }
        Child("child-a", parent.Id, w.A.SpaceId);
        var inB = Child("child-b", parent.Id, w.B.SpaceId);
        Child("grandchild-b", inB.Id, w.B.SpaceId);
        Child("off-on-its-own", parent.Id, w.A.SpaceId, enabled: false);
        var admin = w.User("sys-admin", w.Group("system-admin", null, null, ModularCA.Shared.Authorization.Capabilities.AdministratorTemplate, system: true));

        var request = Activator.CreateInstance(ApiAssembly.Instance.GetTypes().Single(t => t.Name == "UpdateCaRequest"))!;
        request.GetType().GetProperty("IsEnabled")!.SetValue(request, (bool?)false);
        var (status, body) = await SpaceIsolationMatrixTests.SendAsync(w, admin,
            SpaceIsolationMatrixTests.Send("PUT", "Admin.AdminCaController", "UpdateCa", $"/api/v1/admin/authorities/{parent.Id}", ("id", parent.Id), ("request", request)));

        Assert.True(status == 200, body);
        Assert.Contains("\"casBeneathStopIssuing\":3", body);
        Assert.Contains("3 CAs beneath it stop issuing", body);
        var entry = Assert.Single(audit.Entries, e => e.Action == ModularCA.Shared.Enums.AuditActionType.CaDisabled);
        Assert.DoesNotContain(audit.Entries, e => e.Action == ModularCA.Shared.Enums.AuditActionType.CaUpdated);
        Assert.Contains("\"CasBeneathStopIssuing\":3", System.Text.Json.JsonSerializer.Serialize(entry.Details));
        // Nothing beneath is written.
        w.Db.ChangeTracker.Clear();
        Assert.True(w.Db.CertificateAuthorities.Single(c => c.Id == inB.Id).IsEnabled);

        var (listStatus, list) = await SpaceIsolationMatrixTests.SendAsync(w, admin,
            SpaceIsolationMatrixTests.Get("Admin.AdminCaController", "GetCertificateAuthorities", "/api/v1/admin/authorities"));
        Assert.True(listStatus == 200, list);
        Assert.Contains($"Not issuing: {parent.Name} is disabled.", list);

        // Enabling it is its own action with its own count; the CA disabled on its own stays out of it.
        // A name changed with it is a CA updated entry apart.
        var enable = Activator.CreateInstance(request.GetType())!;
        enable.GetType().GetProperty("IsEnabled")!.SetValue(enable, (bool?)true);
        enable.GetType().GetProperty("Name")!.SetValue(enable, "Renamed parent");
        var (enableStatus, enabled) = await SpaceIsolationMatrixTests.SendAsync(w, admin,
            SpaceIsolationMatrixTests.Send("PUT", "Admin.AdminCaController", "UpdateCa", $"/api/v1/admin/authorities/{parent.Id}", ("id", parent.Id), ("request", enable)));
        Assert.True(enableStatus == 200, enabled);
        Assert.Contains("\"CasBeneathResumeIssuing\":3", Details(audit, ModularCA.Shared.Enums.AuditActionType.CaEnabled));
        var update = Details(audit, ModularCA.Shared.Enums.AuditActionType.CaUpdated);
        Assert.Contains("Name", update);
        Assert.DoesNotContain("IsEnabled", update);
        Assert.Single(audit.Entries, e => e.Action == ModularCA.Shared.Enums.AuditActionType.CaDisabled);
    }

    // ---- certificate sign-in at a disable ----------------------------------------------------

    /// <summary>
    /// A world where space A's CA is the only CA groups name for mTLS and the only CA that signed
    /// an enrolled client certificate (two of them; a revoked and an expired one are not counted),
    /// with a system administrator to make the changes.
    /// </summary>
    private static (SpaceIsolationMatrixTests.World W, RecordingAuditService Audit, Guid Admin, ModularCA.Shared.Models.Config.SystemConfig Config) MtlsWorld(bool required)
    {
        var w = new SpaceIsolationMatrixTests.World();
        var audit = new RecordingAuditService();
        w.Services[typeof(IAuditService)] = audit;
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        config.Mtls.Enabled = required;
        config.Mtls.RequiredPaths = required ? ["/api/v1/admin"] : [];
        w.Services[typeof(ModularCA.Shared.Models.Config.SystemConfig)] = config;
        w.Db.CaGroups.Single(g => g.Id == w.A.Group).MtlsSigningCaId = w.A.CaId;
        foreach (var (revoked, days) in new[] { (false, 30), (false, 60), (true, 30), (false, -1) })
            w.Db.MtlsCredentials.Add(new MtlsCredentialEntity
            {
                UserId = Guid.NewGuid(), CertificateId = Guid.NewGuid(), SigningCaId = w.A.CaId, Thumbprint = Guid.NewGuid().ToString("N"),
                SerialNumber = Guid.NewGuid().ToString("N"), IsRevoked = revoked, ExpiresAt = DateTime.UtcNow.AddDays(days),
            });
        w.Db.SaveChanges();
        var admin = w.User("sys-admin", w.Group("system-admin", null, null, ModularCA.Shared.Authorization.Capabilities.AdministratorTemplate, system: true));
        return (w, audit, admin, config);
    }

    private static object UpdateCaRequest(bool? acknowledge)
    {
        var request = Activator.CreateInstance(ApiAssembly.Instance.GetTypes().Single(t => t.Name == "UpdateCaRequest"))!;
        request.GetType().GetProperty("IsEnabled")!.SetValue(request, (bool?)false);
        request.GetType().GetProperty("AcknowledgeMtlsSignInStops")!.SetValue(request, acknowledge);
        return request;
    }

    private static Task<(int Status, string Body)> DisableCaAsync(SpaceIsolationMatrixTests.World w, Guid admin, Guid caId, bool? acknowledge = null)
        => SpaceIsolationMatrixTests.SendAsync(w, admin,
            SpaceIsolationMatrixTests.Send("PUT", "Admin.AdminCaController", "UpdateCa", $"/api/v1/admin/authorities/{caId}", ("id", caId), ("request", UpdateCaRequest(acknowledge))));

    private static Task<(int Status, string Body)> DisableSpaceAsync(SpaceIsolationMatrixTests.World w, Guid admin, Guid spaceId, bool acknowledge = false)
        => SpaceIsolationMatrixTests.SendAsync(w, admin,
            SpaceIsolationMatrixTests.Send("DELETE", "Admin.AdminSpaceController", "Disable", $"/api/v1/admin/spaces/{spaceId}",
                ("id", spaceId), ("mfaToken", w.StepUp(admin, ModularCA.Shared.Enums.StepUpOps.DisableSpace)), ("acknowledgeMtlsSignInStops", acknowledge)));

    private static string Details(RecordingAuditService audit, string action)
        => System.Text.Json.JsonSerializer.Serialize(Assert.Single(audit.Entries, e => e.Action == action).Details);

    [Fact]
    public async Task Disabling_a_ca_answers_and_audits_the_mtls_signing_cas_groups_and_client_certificates_that_stop()
    {
        var (w, audit, admin, _) = MtlsWorld(required: false);

        var (status, body) = await DisableCaAsync(w, admin, w.A.CaId);

        Assert.True(status == 200, body);
        Assert.Contains("\"mtlsSigningCasStopping\":1", body);
        Assert.Contains("\"mtlsGroupsAffected\":1", body);
        Assert.Contains("\"mtlsCredentialsAffected\":2", body);
        Assert.Contains("2 client certificates no longer sign in", body);
        var details = Details(audit, ModularCA.Shared.Enums.AuditActionType.CaDisabled);
        Assert.Contains("\"MtlsCredentialsAffected\":2", details);
        Assert.Contains("\"MtlsSignInStopsAcknowledged\":false", details);
    }

    [Fact]
    public async Task Disabling_the_last_mtls_signing_ca_where_a_client_certificate_is_required_is_refused_until_acknowledged()
    {
        var (w, audit, admin, _) = MtlsWorld(required: true);

        var (refused, refusal) = await DisableCaAsync(w, admin, w.A.CaId);

        Assert.True(refused == 409, refusal);
        Assert.Contains("\"requiresAcknowledgement\":\"acknowledgeMtlsSignInStops\"", refusal);
        Assert.Contains("\"mtlsCredentialsAffected\":2", refusal);
        w.Db.ChangeTracker.Clear();
        Assert.True(w.Db.CertificateAuthorities.Single(c => c.Id == w.A.CaId).IsEnabled);
        Assert.DoesNotContain(audit.Entries, e => e.Action == ModularCA.Shared.Enums.AuditActionType.CaDisabled);

        var (status, body) = await DisableCaAsync(w, admin, w.A.CaId, acknowledge: true);

        Assert.True(status == 200, body);
        w.Db.ChangeTracker.Clear();
        Assert.False(w.Db.CertificateAuthorities.Single(c => c.Id == w.A.CaId).IsEnabled);
        Assert.Contains("\"MtlsSignInStopsAcknowledged\":true", Details(audit, ModularCA.Shared.Enums.AuditActionType.CaDisabled));
    }

    [Fact]
    public async Task A_disable_that_leaves_another_mtls_signing_ca_in_service_needs_no_acknowledgement()
    {
        var (w, _, admin, _) = MtlsWorld(required: true);
        w.Db.CaGroups.Single(g => g.Id == w.B.Group).MtlsSigningCaId = w.B.CaId;
        w.Db.SaveChanges();

        var (status, body) = await DisableCaAsync(w, admin, w.A.CaId);

        Assert.True(status == 200, body);
        Assert.Contains("\"mtlsSigningCasStopping\":1", body);
    }

    [Fact]
    public async Task Disabling_a_space_counts_what_stops_and_is_refused_where_it_leaves_no_mtls_signing_ca_until_acknowledged()
    {
        var (w, audit, admin, config) = MtlsWorld(required: true);

        var (refused, refusal) = await DisableSpaceAsync(w, admin, w.A.SpaceId);

        Assert.True(refused == 409, refusal);
        Assert.Contains("\"requiresAcknowledgement\":\"acknowledgeMtlsSignInStops\"", refusal);
        w.Db.ChangeTracker.Clear();
        Assert.True(w.Db.Spaces.Single(sp => sp.Id == w.A.SpaceId).IsEnabled);

        // The same disable through PUT is held to the same acknowledgement.
        var update = Activator.CreateInstance(ApiAssembly.Instance.GetTypes().Single(t => t.Name == "UpdateSpaceRequest"))!;
        update.GetType().GetProperty("IsEnabled")!.SetValue(update, (bool?)false);
        var (putStatus, putBody) = await SpaceIsolationMatrixTests.SendAsync(w, admin,
            SpaceIsolationMatrixTests.Send("PUT", "Admin.AdminSpaceController", "Update", $"/api/v1/admin/spaces/{w.A.SpaceId}",
                ("id", w.A.SpaceId), ("request", update), ("mfaToken", w.StepUp(admin, ModularCA.Shared.Enums.StepUpOps.DisableSpace))));
        Assert.True(putStatus == 409, putBody);
        Assert.Contains("acknowledgeMtlsSignInStops", putBody);

        var (status, body) = await DisableSpaceAsync(w, admin, w.A.SpaceId, acknowledge: true);

        Assert.True(status == 200, body);
        Assert.Contains("\"mtlsGroupsAffected\":1", body);
        Assert.Contains("\"mtlsCredentialsAffected\":2", body);
        var details = Details(audit, ModularCA.Shared.Enums.AuditActionType.SpaceDisabled);
        Assert.Contains("\"MtlsCredentialsAffected\":2", details);
        Assert.Contains("\"MtlsSignInStopsAcknowledged\":true", details);
    }

    [Fact]
    public async Task A_signing_ca_whose_certificate_is_revoked_or_held_does_not_count_as_vouching_after_the_disable()
    {
        var (w, _, admin, _) = MtlsWorld(required: true);
        w.Db.CaGroups.Single(g => g.Id == w.B.Group).MtlsSigningCaId = w.B.CaId;
        w.Db.Certificates.Single(c => c.CertificateId == w.B.CaCertId).Revoked = true;
        w.Db.SaveChanges();

        var (refused, refusal) = await DisableCaAsync(w, admin, w.A.CaId);

        Assert.True(refused == 409, refusal);
        Assert.Contains("\"requiresAcknowledgement\":\"acknowledgeMtlsSignInStops\"", refusal);
    }

    [Fact]
    public async Task Without_required_paths_a_disable_that_stops_every_mtls_signing_ca_is_not_refused()
    {
        var (w, _, admin, config) = MtlsWorld(required: true);
        config.Mtls.RequiredPaths = [];

        var (status, body) = await DisableSpaceAsync(w, admin, w.A.SpaceId);

        Assert.True(status == 200, body);
        Assert.Contains("\"mtlsCredentialsAffected\":2", body);
    }

    [Fact]
    public async Task The_mtls_impact_reads_a_disable_before_it_is_saved()
    {
        var (w, _, _, _) = MtlsWorld(required: false);
        var root = w.Db.CertificateAuthorities.Single(c => c.Id == w.A.CaId);
        var parentId = root.ParentCaId;

        var none = await MtlsDisableImpact.OfDisablingAsync(w.Db, w.B.CaId, null);
        var byCa = await MtlsDisableImpact.OfDisablingAsync(w.Db, w.A.CaId, null);
        var bySpace = await MtlsDisableImpact.OfDisablingAsync(w.Db, null, w.A.SpaceId);

        Assert.Equal(0, none.SigningCasStopping);
        Assert.False(none.LeavesNoMtlsSigningCa);
        Assert.Equal(new MtlsDisableImpact(1, 1, 2, true), byCa);
        Assert.Equal(byCa, bySpace);
        if (parentId is Guid parent)
            Assert.Equal(byCa, await MtlsDisableImpact.OfDisablingAsync(w.Db, parent, null));
        Assert.False(byCa.NeedsAcknowledgement(true, []));
        Assert.False(byCa.NeedsAcknowledgement(false, ["/api"]));
        Assert.True(byCa.NeedsAcknowledgement(true, ["/api"]));
        w.Db.ChangeTracker.Clear();
        Assert.True(w.Db.CertificateAuthorities.Single(c => c.Id == w.A.CaId).IsEnabled);
    }

    // ---- sessions of the holders a disable stops -------------------------------------------

    /// <summary>
    /// A world with a CA in space B beneath space A's CA, and a system administrator, with no mTLS
    /// required paths and no credentials yet.
    /// </summary>
    private static (SpaceIsolationMatrixTests.World W, RecordingAuditService Audit, Guid Admin, Guid ChildCaId, Guid ChildCertId) SignOutWorld()
    {
        var w = new SpaceIsolationMatrixTests.World();
        var audit = new RecordingAuditService();
        w.Services[typeof(IAuditService)] = audit;
        w.Services[typeof(ModularCA.Shared.Models.Config.SystemConfig)] = new ModularCA.Shared.Models.Config.SystemConfig();
        var childCert = CertRow(isCa: true, w.A.CaCertId, "child of a");
        w.Db.Certificates.Add(childCert);
        var child = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = "child of a", Label = "child-of-a", Type = "Intermediate", SpaceId = w.B.SpaceId,
            ParentCaId = w.A.CaId, CertificateId = childCert.CertificateId, IsEnabled = true,
        };
        w.Db.CertificateAuthorities.Add(child);
        w.Db.SaveChanges();
        var admin = w.User("sys-admin", w.Group("system-admin", null, null, ModularCA.Shared.Authorization.Capabilities.AdministratorTemplate, system: true));
        return (w, audit, admin, child.Id, childCert.CertificateId);
    }

    private static CertificateEntity CertRow(bool isCa, Guid issuer, string cn) => new()
    {
        CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N")[..16].ToUpperInvariant(), SubjectDN = $"CN={cn}", Issuer = "CN=issuer",
        Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1),
        NotAfter = DateTime.UtcNow.AddYears(1), IsCA = isCa, IssuerCertificateId = issuer,
    };

    /// <summary>Gives <paramref name="userId"/> a client certificate signed by <paramref name="caId"/> under <paramref name="caCertId"/>.</summary>
    private static void Enroll(SpaceIsolationMatrixTests.World w, Guid userId, Guid caId, Guid caCertId)
    {
        var leaf = CertRow(isCa: false, caCertId, "holder");
        w.Db.Certificates.Add(leaf);
        w.Db.MtlsCredentials.Add(new MtlsCredentialEntity
        {
            UserId = userId, CertificateId = leaf.CertificateId, SigningCaId = caId, Thumbprint = Guid.NewGuid().ToString("N"),
            SerialNumber = leaf.SerialNumber, ExpiresAt = DateTime.UtcNow.AddDays(30),
        });
        w.Db.SaveChanges();
    }

    /// <summary>An account with two live sessions and, when <paramref name="caId"/> is given, a client certificate it signed.</summary>
    private static Guid Holder(SpaceIsolationMatrixTests.World w, string name, Guid? caId = null, Guid? caCertId = null)
    {
        var user = w.User(name);
        if (caId is Guid ca)
            Enroll(w, user, ca, caCertId!.Value);
        Sessions(w, user);
        return user;
    }

    private static void Sessions(SpaceIsolationMatrixTests.World w, Guid user)
    {
        w.Db.Users.Single(u => u.Id == user).SecurityStamp = "before";
        for (var i = 0; i < 2; i++)
            w.Db.RefreshTokens.Add(new RefreshTokenEntity { UserId = user, Token = Guid.NewGuid().ToString("N"), ExpiresAt = DateTime.UtcNow.AddDays(1) });
        w.Db.SaveChanges();
    }

    private static bool SignedOut(SpaceIsolationMatrixTests.World w, Guid user)
    {
        w.Db.ChangeTracker.Clear();
        var tokens = w.Db.RefreshTokens.Where(t => t.UserId == user).ToList();
        var revoked = tokens.All(t => t.IsRevoked);
        Assert.Equal(revoked, w.Db.Users.Single(u => u.Id == user).SecurityStamp != "before");
        return revoked;
    }

    private static int SessionsEndedAudits(RecordingAuditService audit, string reason)
        => audit.Entries.Count(e => e.Action == ModularCA.Shared.Enums.AuditActionType.UserSessionsEnded
            && System.Text.Json.JsonSerializer.Serialize(e.Details).Contains($"\"{reason}\""));

    [Fact]
    public async Task Disabling_a_ca_signs_out_the_holders_of_certificates_beneath_it_and_nobody_else()
    {
        var (w, audit, admin, childCa, childCert) = SignOutWorld();
        Sessions(w, admin);
        var underA = Holder(w, "under-a", w.A.CaId, w.A.CaCertId);
        var underChild = Holder(w, "under-child", childCa, childCert);
        var underB = Holder(w, "under-b", w.B.CaId, w.B.CaCertId);
        var bystander = Holder(w, "bystander");

        var (status, body) = await DisableCaAsync(w, admin, w.A.CaId);

        Assert.True(status == 200, body);
        Assert.Contains("\"mtlsUsersSignedOut\":2", body);
        Assert.Contains("\"mtlsSessionsEnded\":4", body);
        Assert.Contains("\"callerSignedOut\":false", body);
        Assert.Contains("2 users who signed in with one were signed out", body);
        Assert.True(SignedOut(w, underA));
        Assert.True(SignedOut(w, underChild));
        Assert.False(SignedOut(w, underB));
        Assert.False(SignedOut(w, bystander));
        Assert.False(SignedOut(w, admin));
        var details = Details(audit, ModularCA.Shared.Enums.AuditActionType.CaDisabled);
        Assert.Contains("\"MtlsUsersSignedOut\":2", details);
        Assert.Contains("\"MtlsSessionsEnded\":4", details);
        Assert.Equal(2, SessionsEndedAudits(audit, "mtls_issuer_disabled"));
    }

    [Fact]
    public async Task Disabling_a_ca_beneath_signs_out_only_its_own_holders()
    {
        var (w, audit, admin, childCa, childCert) = SignOutWorld();
        var underA = Holder(w, "under-a", w.A.CaId, w.A.CaCertId);
        var underChild = Holder(w, "under-child", childCa, childCert);

        var (status, body) = await DisableCaAsync(w, admin, childCa);

        Assert.True(status == 200, body);
        Assert.Contains("\"mtlsUsersSignedOut\":1", body);
        Assert.True(SignedOut(w, underChild));
        Assert.False(SignedOut(w, underA));
        Assert.Equal(1, SessionsEndedAudits(audit, "mtls_issuer_disabled"));
    }

    [Fact]
    public async Task Disabling_a_space_signs_out_the_holders_of_its_cas_and_of_cas_beneath_them_elsewhere()
    {
        var (w, audit, admin, childCa, childCert) = SignOutWorld();
        var underA = Holder(w, "under-a", w.A.CaId, w.A.CaCertId);
        var underChild = Holder(w, "under-child", childCa, childCert);
        var underB = Holder(w, "under-b", w.B.CaId, w.B.CaCertId);
        var bystander = Holder(w, "bystander");

        var (status, body) = await DisableSpaceAsync(w, admin, w.A.SpaceId);

        Assert.True(status == 200, body);
        Assert.Contains("\"mtlsUsersSignedOut\":2", body);
        Assert.Contains("\"mtlsSessionsEnded\":4", body);
        Assert.True(SignedOut(w, underA));
        Assert.True(SignedOut(w, underChild));
        Assert.False(SignedOut(w, underB));
        Assert.False(SignedOut(w, bystander));
        var details = Details(audit, ModularCA.Shared.Enums.AuditActionType.SpaceDisabled);
        Assert.Contains("\"MtlsUsersSignedOut\":2", details);
        Assert.Equal(2, SessionsEndedAudits(audit, "mtls_issuer_space_disabled"));
    }

    [Fact]
    public async Task Disabling_a_space_through_put_signs_out_the_same_holders()
    {
        var (w, audit, admin, childCa, childCert) = SignOutWorld();
        var underA = Holder(w, "under-a", w.A.CaId, w.A.CaCertId);
        var underB = Holder(w, "under-b", w.B.CaId, w.B.CaCertId);
        var update = Activator.CreateInstance(ApiAssembly.Instance.GetTypes().Single(t => t.Name == "UpdateSpaceRequest"))!;
        update.GetType().GetProperty("IsEnabled")!.SetValue(update, (bool?)false);

        var (status, body) = await SpaceIsolationMatrixTests.SendAsync(w, admin,
            SpaceIsolationMatrixTests.Send("PUT", "Admin.AdminSpaceController", "Update", $"/api/v1/admin/spaces/{w.A.SpaceId}",
                ("id", w.A.SpaceId), ("request", update), ("mfaToken", w.StepUp(admin, ModularCA.Shared.Enums.StepUpOps.DisableSpace))));

        Assert.True(status == 200, body);
        Assert.Contains("\"mtlsUsersSignedOut\":1", body);
        Assert.Contains("\"mtlsSessionsEnded\":2", body);
        Assert.True(SignedOut(w, underA));
        Assert.False(SignedOut(w, underB));
        Assert.Contains("\"MtlsUsersSignedOut\":1", Details(audit, ModularCA.Shared.Enums.AuditActionType.SpaceUpdated));
        Assert.Equal(1, SessionsEndedAudits(audit, "mtls_issuer_space_disabled"));
    }

    [Fact]
    public async Task An_administrator_whose_own_certificate_stops_gets_the_answer_and_is_signed_out()
    {
        var (w, _, admin, _, _) = SignOutWorld();
        Enroll(w, admin, w.A.CaId, w.A.CaCertId);
        Sessions(w, admin);

        var (status, body) = await DisableCaAsync(w, admin, w.A.CaId);

        Assert.True(status == 200, body);
        Assert.Contains("\"callerSignedOut\":true", body);
        Assert.True(SignedOut(w, admin));
    }

    [Fact]
    public async Task A_certificate_already_stopped_or_revoked_is_not_counted_again()
    {
        var (w, _, admin, childCa, childCert) = SignOutWorld();
        var underChild = Holder(w, "under-child", childCa, childCert);
        var revoked = Holder(w, "revoked", w.A.CaId, w.A.CaCertId);
        w.Db.Certificates.Single(c => c.CertificateId == w.Db.MtlsCredentials.Single(m => m.UserId == revoked).CertificateId).Revoked = true;
        w.Db.CertificateAuthorities.Single(c => c.Id == childCa).IsEnabled = false;
        w.Db.SaveChanges();

        var (status, body) = await DisableCaAsync(w, admin, w.A.CaId);

        Assert.True(status == 200, body);
        Assert.Contains("\"mtlsUsersSignedOut\":0", body);
        Assert.False(SignedOut(w, underChild));
        Assert.False(SignedOut(w, revoked));
    }

    // ---- sessions of the holders a revocation or hold of a CA certificate stops ------------

    private static CertificateRevocationService Revocations(SpaceIsolationMatrixTests.World w, IAuditService audit)
        => new(w.Db, InstanceCeremonyEndpointTests.Fake<IKeystoreCertificates>.Create(), new CertificateStore(w.Db),
            InstanceCeremonyEndpointTests.Fake<INotificationService>.Create(), InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(),
            NullLogger<CertificateRevocationService>.Instance, null, audit);

    private static readonly RevocationActor Officer = new(Guid.NewGuid(), "officer");

    private static async Task<bool> UsableAsync(SpaceIsolationMatrixTests.World w, Guid user)
    {
        w.Db.ChangeTracker.Clear();
        return await w.Db.MtlsCredentials.Where(await ModularCA.Core.Helpers.MtlsCredentialStatus.UsableAsync(w.Db, DateTime.UtcNow)).AnyAsync(c => c.UserId == user);
    }

    [Fact]
    public async Task Revoking_a_ca_certificate_signs_out_the_holders_of_certificates_beneath_it_and_nobody_else()
    {
        var (w, audit, _, childCa, childCert) = SignOutWorld();
        var underA = Holder(w, "under-a", w.A.CaId, w.A.CaCertId);
        var underChild = Holder(w, "under-child", childCa, childCert);
        var underB = Holder(w, "under-b", w.B.CaId, w.B.CaCertId);
        var bystander = Holder(w, "bystander");
        w.Db.ChangeTracker.Clear();

        await Revocations(w, audit).RevokeQuietlyAsync(w.A.CaCertId, ModularCA.Shared.Enums.RevocationReason.CACompromise, Officer);

        Assert.True(SignedOut(w, underA));
        Assert.True(SignedOut(w, underChild));
        Assert.False(SignedOut(w, underB));
        Assert.False(SignedOut(w, bystander));
        Assert.Equal(2, SessionsEndedAudits(audit, "mtls_issuer_revoked"));
        Assert.All(audit.Scoped.Where(e => e.Action == ModularCA.Shared.Enums.AuditActionType.UserSessionsEnded), e => Assert.Equal("officer", e.ActorUsername));
    }

    [Fact]
    public async Task Holding_a_ca_certificate_signs_out_the_holders_beneath_and_a_release_lets_their_certificates_count_again()
    {
        var (w, audit, _, childCa, childCert) = SignOutWorld();
        var underChild = Holder(w, "under-child", childCa, childCert);
        var underB = Holder(w, "under-b", w.B.CaId, w.B.CaCertId);
        w.Db.ChangeTracker.Clear();
        var revocations = Revocations(w, audit);

        await revocations.HoldCertificateAsync(childCert, null, Officer);

        Assert.True(SignedOut(w, underChild));
        Assert.False(SignedOut(w, underB));
        Assert.Equal(1, SessionsEndedAudits(audit, "mtls_issuer_on_hold"));
        Assert.False(await UsableAsync(w, underChild));

        w.Db.ChangeTracker.Clear();
        await revocations.UnholdCertificateAsync(childCert, null, Officer);

        Assert.True(await UsableAsync(w, underChild));
        Assert.Equal(1, SessionsEndedAudits(audit, "mtls_issuer_on_hold"));
    }

    [Fact]
    public async Task Revoking_a_leaf_ends_only_its_own_holders_sessions_as_before()
    {
        var (w, audit, _, _, _) = SignOutWorld();
        var holder = Holder(w, "holder", w.A.CaId, w.A.CaCertId);
        var neighbour = Holder(w, "neighbour", w.A.CaId, w.A.CaCertId);
        var leaf = w.Db.MtlsCredentials.Single(m => m.UserId == holder).CertificateId!.Value;
        w.Db.ChangeTracker.Clear();

        await Revocations(w, audit).RevokeQuietlyAsync(leaf, ModularCA.Shared.Enums.RevocationReason.KeyCompromise, Officer);

        Assert.True(SignedOut(w, holder));
        Assert.False(SignedOut(w, neighbour));
        Assert.Equal(0, SessionsEndedAudits(audit, "mtls_issuer_revoked"));
    }

    // ---- a sign-in at the moment of the disable --------------------------------------------

    /// <summary>
    /// Throws the conflict the account row's concurrency token raises on PostgreSQL, the first
    /// <paramref name="times"/> saves that write an account, after an account row was changed by
    /// another writer (<paramref name="concurrent"/>), as a sign-in at that moment would.
    /// </summary>
    private sealed class AccountConflict(int times, Action concurrent) : Microsoft.EntityFrameworkCore.Diagnostics.SaveChangesInterceptor
    {
        private int _left = times;

        public override ValueTask<Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<int>> SavingChangesAsync(
            Microsoft.EntityFrameworkCore.Diagnostics.DbContextEventData eventData, Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            var users = eventData.Context!.ChangeTracker.Entries<UserEntity>().Where(e => e.State == EntityState.Modified).ToList();
            if (users.Count > 0 && _left-- > 0)
            {
                concurrent();
                // The entries EF itself hands a concurrency exception, as the relational provider does.
#pragma warning disable EF1001
                var entries = users.Select(e => (Microsoft.EntityFrameworkCore.Update.IUpdateEntry)Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions.GetInfrastructure<Microsoft.EntityFrameworkCore.ChangeTracking.Internal.InternalEntityEntry>(e)).ToList();
#pragma warning restore EF1001
                throw new DbUpdateConcurrencyException("The account row was written meanwhile.", entries);
            }
            return base.SavingChangesAsync(eventData, result, cancellationToken);
        }
    }

    private static ModularCADbContext ContextWith(string database, Microsoft.EntityFrameworkCore.Diagnostics.IInterceptor interceptor)
        => new(new DbContextOptionsBuilder<ModularCADbContext>()
            .UseInMemoryDatabase(database)
            .ConfigureWarnings(c => c.Ignore(Microsoft.EntityFrameworkCore.Diagnostics.InMemoryEventId.TransactionIgnoredWarning))
            .AddInterceptors(interceptor)
            .Options);

    [Fact]
    public async Task A_sign_in_at_the_moment_of_a_disable_does_not_fail_it_and_keeps_what_the_sign_in_wrote()
    {
        var database = $"conflict-{Guid.NewGuid():N}";
        var (spaceId, caId, caCertId, holder) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var signedInAt = new DateTime(2026, 12, 20, 9, 0, 0, DateTimeKind.Utc);
        Guid lateToken;
        using (var seed = InMemoryDbContextFactory.Create(database))
        {
            seed.Spaces.Add(new SpaceEntity { Id = spaceId, Name = "s", Slug = "s" });
            seed.Certificates.Add(new CertificateEntity { CertificateId = caCertId, SerialNumber = "01", SubjectDN = "CN=ca", Issuer = "CN=ca", Pem = "stub", IsCA = true, NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(1) });
            seed.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = caId, Name = "ca", Label = "ca", SpaceId = spaceId, CertificateId = caCertId, IsEnabled = true });
            seed.Users.Add(new UserEntity { Id = holder, Username = "holder", Email = "holder@example.test", SecurityStamp = "before" });
            var leaf = new CertificateEntity { CertificateId = Guid.NewGuid(), SerialNumber = "02", SubjectDN = "CN=holder", Issuer = "CN=ca", Pem = "stub", IssuerCertificateId = caCertId, NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(1) };
            seed.Certificates.Add(leaf);
            seed.MtlsCredentials.Add(new MtlsCredentialEntity { UserId = holder, CertificateId = leaf.CertificateId, SigningCaId = caId, Thumbprint = "t", SerialNumber = "02", ExpiresAt = DateTime.UtcNow.AddDays(30) });
            seed.RefreshTokens.Add(new RefreshTokenEntity { UserId = holder, Token = "early", ExpiresAt = DateTime.UtcNow.AddDays(1) });
            seed.SaveChanges();
        }

        // The sign-in writes the account's last sign-in time and a new session after the disable read them.
        var late = new RefreshTokenEntity { UserId = holder, Token = "late", ExpiresAt = DateTime.UtcNow.AddDays(1) };
        lateToken = late.Id;
        void SignIn()
        {
            using var other = InMemoryDbContextFactory.Create(database);
            other.Users.Single(u => u.Id == holder).LastLoginAt = signedInAt;
            other.RefreshTokens.Add(late);
            other.SaveChanges();
        }

        using (var db = ContextWith(database, new AccountConflict(1, SignIn)))
        {
            var signedOut = await MtlsIssuerSignOut.EndAsync(db, caId, null, DateTime.UtcNow);
            db.CertificateAuthorities.Single(c => c.Id == caId).IsEnabled = false;
            await ModularCA.Core.Helpers.UserSessionTermination.SaveChangesAsync(db, DateTime.UtcNow);
            Assert.Equal(1, signedOut.UsersSignedOut);
        }

        using var check = InMemoryDbContextFactory.Create(database);
        Assert.False(check.CertificateAuthorities.Single(c => c.Id == caId).IsEnabled);
        var user = check.Users.Single(u => u.Id == holder);
        Assert.NotEqual("before", user.SecurityStamp);
        Assert.Equal(signedInAt, user.LastLoginAt);
        Assert.All(check.RefreshTokens.Where(t => t.UserId == holder).ToList(), t => Assert.True(t.IsRevoked, t.Token));
        Assert.Contains(check.RefreshTokens.ToList(), t => t.Id == lateToken);
    }

    [Fact]
    public async Task A_conflict_that_outlasts_the_attempts_fails_the_disable_and_saves_nothing()
    {
        var database = $"conflict-{Guid.NewGuid():N}";
        var (caId, holder) = (Guid.NewGuid(), Guid.NewGuid());
        using (var seed = InMemoryDbContextFactory.Create(database))
        {
            seed.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = caId, Name = "ca", Label = "ca", IsEnabled = true });
            seed.Users.Add(new UserEntity { Id = holder, Username = "holder", Email = "holder@example.test", SecurityStamp = "before" });
            seed.SaveChanges();
        }

        using (var db = ContextWith(database, new AccountConflict(ModularCA.Core.Helpers.UserSessionTermination.SaveAttempts, () => { })))
        {
            await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(db, [holder], DateTime.UtcNow);
            db.CertificateAuthorities.Single(c => c.Id == caId).IsEnabled = false;
            await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() => ModularCA.Core.Helpers.UserSessionTermination.SaveChangesAsync(db, DateTime.UtcNow));
        }

        using var check = InMemoryDbContextFactory.Create(database);
        Assert.True(check.CertificateAuthorities.Single(c => c.Id == caId).IsEnabled);
        Assert.Equal("before", check.Users.Single(u => u.Id == holder).SecurityStamp);
    }

    [Fact]
    public async Task A_conflict_on_another_row_is_not_retried()
    {
        var database = $"conflict-{Guid.NewGuid():N}";
        var holder = Guid.NewGuid();
        using (var seed = InMemoryDbContextFactory.Create(database))
        {
            seed.Users.Add(new UserEntity { Id = holder, Username = "holder", Email = "holder@example.test", SecurityStamp = "before" });
            seed.SaveChanges();
        }

        using var db = ContextWith(database, new AccountConflict(1, () => { }));
        var user = db.Users.Single(u => u.Id == holder);
        user.LastLoginAt = DateTime.UtcNow;
        await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(db, user, DateTime.UtcNow);

        // The account's change here is more than its stamp, so it is not this caller's to resolve.
        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() => ModularCA.Core.Helpers.UserSessionTermination.SaveChangesAsync(db, DateTime.UtcNow));
    }
}
