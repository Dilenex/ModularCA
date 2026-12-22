using ModularCA.Core.Services;
using ModularCA.Core.Services.Msae;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.CertificateTemplates;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// What a certificate template may name and how it changes: the profiles must fit its CA, every
/// enabled template is offered to Windows under an OID it keeps, an edit raises the minor version,
/// and a caller still asking for a template that is not offered is told so rather than ignored.
/// </summary>
public class CertificateTemplateRulesTests
{
    private sealed class World
    {
        public ModularCADbContext Db { get; } = InMemoryDbContextFactory.Create();
        public CertificateTemplateService Service => new(Db);
        public Guid SpaceId { get; } = Guid.NewGuid();
        public CertificateAuthorityEntity CaA { get; }
        public CertificateAuthorityEntity CaB { get; }
        public SigningProfileEntity SigningA { get; }
        public SigningProfileEntity SigningB { get; }
        public CertProfileEntity Leaf { get; }

        public World()
        {
            CaA = Ca("a");
            CaB = Ca("b");
            SigningA = Signing(CaA);
            SigningB = Signing(CaB);
            Leaf = Profile("leaf");
            Db.SaveChanges();
        }

        private CertificateAuthorityEntity Ca(string label)
        {
            var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = $"CA {label}", Label = label, SpaceId = SpaceId, CertificateId = Guid.NewGuid(), IsEnabled = true };
            Db.CertificateAuthorities.Add(ca);
            return ca;
        }

        private SigningProfileEntity Signing(CertificateAuthorityEntity ca)
        {
            var p = new SigningProfileEntity { Id = Guid.NewGuid(), Name = $"signing-{ca.Label}", IssuerId = ca.CertificateId };
            Db.SigningProfiles.Add(p);
            return p;
        }

        public CertProfileEntity Profile(string name, bool caProfile = false)
        {
            var p = new CertProfileEntity { Id = Guid.NewGuid(), Name = name, SpaceId = SpaceId, IsCaProfile = caProfile, KeyUsages = "[]", ExtendedKeyUsages = "[]" };
            Db.CertProfiles.Add(p);
            Db.SaveChanges();
            return p;
        }

        public CreateCertificateTemplateRequest Request(string name = "Workstation") => new()
        {
            Name = name, CaId = CaA.Id, CertProfileId = Leaf.Id, SigningProfileId = SigningA.Id, IsEnabled = true,
        };
    }

    private static async Task<string> RefusedAsync(Func<Task> act)
        => Assert.IsType<CertificateTemplateRefusedException>(await Record.ExceptionAsync(act)).Code;

    [Fact]
    public async Task A_signing_profile_of_another_ca_is_refused()
    {
        var w = new World();
        var request = w.Request();
        request.SigningProfileId = w.SigningB.Id;
        Assert.Equal(ErrorCodes.TemplateProfileNotForCa, await RefusedAsync(() => w.Service.CreateAsync(request)));
        Assert.Empty(w.Db.CertificateTemplates);
    }

    [Fact]
    public async Task A_ca_profile_or_an_infrastructure_profile_is_refused()
    {
        var w = new World();
        var request = w.Request();
        request.CertProfileId = w.Profile("issuing", caProfile: true).Id;
        Assert.Equal(ErrorCodes.TemplateProfileNotForCa, await RefusedAsync(() => w.Service.CreateAsync(request)));

        var responder = w.Profile("responder");
        w.CaB.OcspResponderCertProfileId = responder.Id;
        await w.Db.SaveChangesAsync();
        request.CertProfileId = responder.Id;
        Assert.Equal(ErrorCodes.InfrastructureProfileAsDefault, await RefusedAsync(() => w.Service.CreateAsync(request)));
    }

    [Fact]
    public async Task A_request_profile_bound_to_another_ca_is_refused_and_one_of_this_ca_is_accepted()
    {
        var w = new World();
        var other = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "b-only", CertificateAuthorityId = w.CaB.Id };
        var own = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "a-only", CertificateAuthorityId = w.CaA.Id };
        w.Db.RequestProfiles.AddRange(other, own);
        await w.Db.SaveChangesAsync();

        var request = w.Request();
        request.RequestProfileId = other.Id;
        Assert.Equal(ErrorCodes.TemplateProfileNotForCa, await RefusedAsync(() => w.Service.CreateAsync(request)));
        request.RequestProfileId = own.Id;
        Assert.Equal(own.Id, (await w.Service.CreateAsync(request)).RequestProfileId);
    }

    [Fact]
    public async Task Every_template_gets_an_oid_and_an_edit_keeps_it_and_raises_the_minor_version()
    {
        var w = new World();
        var created = await w.Service.CreateAsync(w.Request());
        Assert.True(MsaeTemplateOids.IsValid(created.MsaeTemplateOid));
        Assert.True(created.OfferedToWindows);
        Assert.Equal((100, 0), (created.MsaeMajorVersion, created.MsaeMinorVersion));

        var edit = new UpdateCertificateTemplateRequest
        {
            Name = "Workstation", CaId = w.CaA.Id, CertProfileId = w.Profile("leaf-2").Id, SigningProfileId = w.SigningA.Id, IsEnabled = true, MsaeMachineType = false,
        };
        var edited = await w.Service.UpdateAsync(created.Id, edit);
        Assert.Equal(created.MsaeTemplateOid, edited.MsaeTemplateOid);
        Assert.Equal((100, 1), (edited.MsaeMajorVersion, edited.MsaeMinorVersion));
        Assert.False(edited.MsaeMachineType);

        // The description is not something Windows reads: no new version.
        edit.Description = "for laptops";
        var described = await w.Service.UpdateAsync(created.Id, edit);
        Assert.Equal((100, 1), (described.MsaeMajorVersion, described.MsaeMinorVersion));

        edit.MsaeMajorVersion = 101;
        var raised = await w.Service.UpdateAsync(created.Id, edit);
        Assert.Equal((101, 0), (raised.MsaeMajorVersion, raised.MsaeMinorVersion));

        edit.MsaeMajorVersion = 100;
        Assert.Equal(ErrorCodes.ConfigurationRefused, await RefusedAsync(() => w.Service.UpdateAsync(created.Id, edit)));
    }

    [Fact]
    public async Task A_template_with_no_oid_yet_is_not_offered_and_gets_one_when_it_is_saved()
    {
        var w = new World();
        var legacy = new CertificateTemplateEntity { Id = Guid.NewGuid(), Name = "legacy", CaId = w.CaA.Id, CertProfileId = w.Leaf.Id, SigningProfileId = w.SigningA.Id, IsEnabled = true };
        w.Db.CertificateTemplates.Add(legacy);
        await w.Db.SaveChangesAsync();
        Assert.False((await w.Service.GetByIdAsync(legacy.Id))!.OfferedToWindows);

        var saved = await w.Service.UpdateAsync(legacy.Id, new UpdateCertificateTemplateRequest
        {
            Name = "legacy", CaId = w.CaA.Id, CertProfileId = w.Leaf.Id, SigningProfileId = w.SigningA.Id, IsEnabled = true,
        });
        Assert.Equal(MsaeTemplateOids.FromTemplateId(legacy.Id), saved.MsaeTemplateOid);
        Assert.True(saved.OfferedToWindows);
    }

    [Fact]
    public async Task Offer_to_windows_false_on_an_enabled_template_is_refused_not_ignored()
    {
        var w = new World();
        var request = w.Request();
        request.OfferToWindows = false;
        Assert.Equal(ErrorCodes.TemplateOfferRetired, await RefusedAsync(() => w.Service.CreateAsync(request)));

        // A disabled template is offered to no one, so the old field asks nothing contradictory.
        request.IsEnabled = false;
        Assert.False((await w.Service.CreateAsync(request)).OfferedToWindows);

        var second = w.Request("Server");
        second.OfferToWindows = true;
        Assert.True((await w.Service.CreateAsync(second)).OfferedToWindows);
    }

    [Fact]
    public async Task A_name_or_oid_another_template_has_is_refused_without_saying_whose()
    {
        var w = new World();
        var first = await w.Service.CreateAsync(w.Request());

        var onB = w.Request();
        onB.CaId = w.CaB.Id;
        onB.SigningProfileId = w.SigningB.Id;
        var ex = Assert.IsType<CertificateTemplateRefusedException>(await Record.ExceptionAsync(() => new CertificateTemplateService(w.Db).CreateAsync(onB)));
        Assert.Equal(ErrorCodes.NameAlreadyTaken, ex.Code);
        Assert.DoesNotContain(w.CaA.Name, ex.Message);
        w.Db.ChangeTracker.Clear();

        onB.Name = "Server";
        onB.MsaeTemplateOid = first.MsaeTemplateOid;
        Assert.Equal(ErrorCodes.NameAlreadyTaken, await RefusedAsync(() => w.Service.CreateAsync(onB)));
        w.Db.ChangeTracker.Clear();

        onB.MsaeTemplateOid = null;
        var second = await w.Service.CreateAsync(onB);
        var rename = new UpdateCertificateTemplateRequest { Name = "Workstation", CaId = w.CaB.Id, CertProfileId = w.Leaf.Id, SigningProfileId = w.SigningB.Id, IsEnabled = true };
        Assert.Equal(ErrorCodes.NameAlreadyTaken, await RefusedAsync(() => w.Service.UpdateAsync(second.Id, rename)));
    }

    [Fact]
    public async Task A_template_that_stopped_fitting_its_ca_can_still_be_switched_off()
    {
        var w = new World();
        var created = await w.Service.CreateAsync(w.Request());
        w.SigningA.IssuerId = Guid.NewGuid();
        await w.Db.SaveChangesAsync();
        UpdateCertificateTemplateRequest Edit(bool enabled, Guid signing) => new() { Name = "Workstation", CaId = w.CaA.Id, CertProfileId = w.Leaf.Id, SigningProfileId = signing, IsEnabled = enabled };

        Assert.Equal(ErrorCodes.TemplateProfileNotForCa, await RefusedAsync(() => w.Service.UpdateAsync(created.Id, Edit(true, w.SigningA.Id))));
        Assert.Equal(ErrorCodes.TemplateProfileNotForCa, await RefusedAsync(() => w.Service.UpdateAsync(created.Id, Edit(false, w.SigningB.Id))));
        Assert.False((await w.Service.UpdateAsync(created.Id, Edit(false, w.SigningA.Id))).IsEnabled);
    }

    /// <summary>
    /// A template is held to the pair rule when it is saved, as enrollment holds it (MCA-CFG-022):
    /// a request profile that does not allow its certificate profile is refused, naming what it
    /// allows; an allowed pair saves; and one stored mismatched can still be switched off as it is.
    /// </summary>
    [Fact]
    public async Task A_template_whose_request_profile_does_not_allow_its_certificate_profile_is_refused()
    {
        var w = new World();
        var allowed = w.Profile("Workstation Auth");
        var rule = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "Domain Computers", SubjectDnRules = "[]", SanRules = "{}",
            DefaultCertProfileId = allowed.Id, AllowedCertProfileIds = $"[\"{allowed.Id}\"]",
        };
        w.Db.RequestProfiles.Add(rule);
        await w.Db.SaveChangesAsync();
        var request = w.Request();
        request.RequestProfileId = rule.Id;

        var refused = Assert.IsType<CertificateTemplateRefusedException>(await Record.ExceptionAsync(() => w.Service.CreateAsync(request)));
        Assert.Equal(ErrorCodes.RequestProfileRefused, refused.Code);
        Assert.Contains("'Domain Computers' does not permit this request", refused.Message);
        Assert.Contains("Allowed: Workstation Auth", refused.Message);
        w.Db.ChangeTracker.Clear();

        request.CertProfileId = allowed.Id;
        var saved = await w.Service.CreateAsync(request);

        var stored = w.Db.CertificateTemplates.Single(t => t.Id == saved.Id);
        stored.CertProfileId = w.Leaf.Id;
        await w.Db.SaveChangesAsync();
        UpdateCertificateTemplateRequest Edit(bool enabled) => new() { Name = "Workstation", CaId = w.CaA.Id, CertProfileId = w.Leaf.Id, SigningProfileId = w.SigningA.Id, RequestProfileId = rule.Id, IsEnabled = enabled };
        Assert.Equal(ErrorCodes.RequestProfileRefused, await RefusedAsync(() => w.Service.UpdateAsync(saved.Id, Edit(true))));
        Assert.False((await w.Service.UpdateAsync(saved.Id, Edit(false))).IsEnabled);
    }
}
