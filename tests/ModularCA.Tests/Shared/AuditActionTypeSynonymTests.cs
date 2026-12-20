using ModularCA.Shared.Enums;
using Xunit;

namespace ModularCA.Tests.Shared;

/// <summary>
/// New space events have Space* names and recorded rows keep the retired Tenant* names, so an
/// audit search for either finds both. The same holds for a canceled ceremony, recorded as
/// <c>KeyCeremonyCancelled</c> before 0.4.6 and as <c>KeyCeremonyCanceled</c> since.
/// </summary>
public class AuditActionTypeSynonymTests
{
    [Theory]
    [InlineData(AuditActionType.SpaceCreated, AuditActionType.TenantCreated)]
    [InlineData(AuditActionType.SpaceUpdated, AuditActionType.TenantUpdated)]
    [InlineData(AuditActionType.SpaceDisabled, AuditActionType.TenantDisabled)]
    [InlineData(AuditActionType.SpacePolicyChangeApplied, AuditActionType.TenantPolicyChangeApplied)]
    public void A_space_event_and_its_retired_name_are_synonyms(string current, string retired)
    {
        Assert.Equal([current, retired], AuditActionType.Synonyms(current));
        Assert.Equal([retired, current], AuditActionType.Synonyms(retired));
    }

    [Fact]
    public void A_canceled_ceremony_and_its_retired_spelling_are_synonyms()
    {
        Assert.Equal("KeyCeremonyCanceled", AuditActionType.KeyCeremonyCanceled);
        Assert.Equal("KeyCeremonyCancelled", AuditActionType.RetiredKeyCeremonyCancelled);
        Assert.Equal(["KeyCeremonyCanceled", "KeyCeremonyCancelled"], AuditActionType.Synonyms("KeyCeremonyCanceled"));
        Assert.Equal(["KeyCeremonyCancelled", "KeyCeremonyCanceled"], AuditActionType.Synonyms("KeyCeremonyCancelled"));
    }

    /// <summary>
    /// The expired-certificate count revokes nothing and was audited as
    /// <c>ExpiredCertificatesRevoked</c>. New rows say <c>ExpiredCertificatesCounted</c>; old rows
    /// keep their name (it is in their hash), stay listed for the Action filter, and either name
    /// finds both.
    /// </summary>
    [Fact]
    public void The_expired_certificate_count_has_a_truthful_name_and_its_old_one_stays_findable()
    {
        Assert.Equal("ExpiredCertificatesCounted", AuditActionType.ExpiredCertificatesCounted);
        Assert.Equal("ExpiredCertificatesRevoked", AuditActionType.RetiredExpiredCertificatesRevoked);
        Assert.Equal(["ExpiredCertificatesCounted", "ExpiredCertificatesRevoked"], AuditActionType.Synonyms("ExpiredCertificatesCounted"));
        Assert.Equal(["ExpiredCertificatesRevoked", "ExpiredCertificatesCounted"], AuditActionType.Synonyms("ExpiredCertificatesRevoked"));
        Assert.Contains("ExpiredCertificatesCounted", AuditActionType.All);
        Assert.Contains("ExpiredCertificatesRevoked", AuditActionType.All);
    }

    [Fact]
    public void Other_action_types_match_only_themselves()
    {
        Assert.Equal([AuditActionType.CertificateIssued], AuditActionType.Synonyms(AuditActionType.CertificateIssued));
        Assert.Equal([AuditActionType.TenantHostnameCreated], AuditActionType.Synonyms(AuditActionType.TenantHostnameCreated));
    }
}
