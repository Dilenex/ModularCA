using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;

namespace ModularCA.Core.Services;

/// <summary>
/// Resolves the appropriate CA and its protocol-specific profile configuration from a label and protocol.
/// </summary>
public class CaResolverService(ModularCADbContext db) : ICaResolverService
{
    /// <summary>
    /// Resolves the CA, protocol-specific signing/cert profile, and optional request profile
    /// from the given label and protocol identifier, for a request that may issue. A CA out of
    /// service (disabled, in a disabled space or beneath a disabled CA, <see cref="CaServiceRule"/>)
    /// is refused with <see cref="CaServiceRule.NotIssuing"/>. A configuration without both profiles, or whose
    /// signing profile issues from another CA, is refused, by the rules of <see cref="ProtocolRunnability"/>.
    /// </summary>
    public Task<ResolvedCaContext> ResolveAsync(string? caLabel, string protocol)
        => ResolveCoreAsync(caLabel, protocol, anyState: false);

    /// <inheritdoc />
    public Task<ResolvedCaContext> ResolveInAnyStateAsync(string? caLabel, string protocol)
        => ResolveCoreAsync(caLabel, protocol, anyState: true);

    /// <summary>
    /// <see cref="ResolveAsync"/>'s rules; with <paramref name="anyState"/> a CA out of service
    /// (<see cref="CaServiceRule"/>) still resolves, for revocation and status requests.
    /// </summary>
    private async Task<ResolvedCaContext> ResolveCoreAsync(string? caLabel, string protocol, bool anyState)
    {
        var ca = await FindAddressedCaInAnyStateAsync(db, caLabel);
        if (!anyState && ca != null && await CaServiceRule.OutOfServiceAsync(db, ca))
            throw new InvalidOperationException(CaServiceRule.NotIssuing);
        ca = ca
            ?? throw new InvalidOperationException(
                caLabel != null
                    ? $"CA with label '{caLabel}' not found or disabled."
                    : "No enabled Certificate Authority found. Run bootstrap or create a CA.");

        // SSH CAs cannot serve X.509 protocols
        if (ca.IsSshCa)
            throw new InvalidOperationException(
                $"CA '{ca.Name}' is an SSH CA and does not support X.509 protocol '{protocol}'.");

        var protocolUpper = protocol.ToUpperInvariant();
        var config = await db.CaProtocolConfigs
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CaId == ca.Id && c.Protocol == protocolUpper);

        if (config != null && !config.IsEnabled)
            throw new InvalidOperationException(
                $"Protocol '{protocol}' is disabled for CA '{ca.Name}'.");

        if (config == null || !ProtocolRunnability.HasBothProfiles(config.SigningProfileId, config.CertProfileId))
            throw new InvalidOperationException(
                $"Protocol '{protocol}' is not fully configured for CA '{ca.Name}'. " +
                $"Assign both a signing profile and certificate profile in the Protocol Configuration page.");

        await EnsureSigningProfileIssuesFromAsync(config.SigningProfileId!.Value, ca,
            $"Protocol '{protocol}' on CA '{ca.Name}'",
            "Choose one of this CA's signing profiles in the Protocol Configuration page.");

        return new ResolvedCaContext
        {
            Ca = ca,
            SigningProfileId = config.SigningProfileId!.Value,
            CertProfileId = config.CertProfileId!.Value,
            RequestProfileId = config.RequestProfileId
        };
    }

    /// <summary>
    /// Resolves the CA, signing profile, cert profile, and optional request profile
    /// from a named certificate template. Throws if the template is not found or disabled, or its
    /// signing profile does not issue from its CA.
    /// </summary>
    public async Task<ResolvedCaContext> ResolveByTemplateAsync(string templateName)
    {
        var template = await db.CertificateTemplates
            .AsNoTracking()
            .Include(t => t.Ca)
            .FirstOrDefaultAsync(t => t.Name == templateName)
            ?? throw new InvalidOperationException(
                $"Certificate template '{templateName}' not found.");

        if (!template.IsEnabled)
            throw new InvalidOperationException(
                $"Certificate template '{templateName}' is disabled.");

        if (template.Ca == null || await CaServiceRule.OutOfServiceAsync(db, template.Ca))
            throw new InvalidOperationException(
                $"CA for template '{templateName}' is not found or not issuing.");

        await EnsureSigningProfileIssuesFromAsync(template.SigningProfileId, template.Ca,
            $"Certificate template '{templateName}' on CA '{template.Ca.Name}'",
            "Choose one of this CA's signing profiles on the template.");

        return new ResolvedCaContext
        {
            Ca = template.Ca,
            SigningProfileId = template.SigningProfileId,
            CertProfileId = template.CertProfileId,
            RequestProfileId = template.RequestProfileId
        };
    }

    /// <summary>
    /// Refuses a protocol configuration or certificate template whose signing profile does not
    /// issue from <paramref name="ca"/>'s current certificate, so a stale or tampered row cannot
    /// make one CA's endpoint issue from another. <paramref name="subject"/> names the row and
    /// <paramref name="fix"/> says what to change.
    /// </summary>
    private async Task EnsureSigningProfileIssuesFromAsync(Guid signingProfileId, CertificateAuthorityEntity ca, string subject, string fix)
    {
        var issuerId = await db.SigningProfiles.AsNoTracking()
            .Where(sp => sp.Id == signingProfileId)
            .Select(sp => sp.IssuerId)
            .FirstOrDefaultAsync();
        if (!ProtocolRunnability.SigningProfileIssuesFrom(issuerId, ca.CertificateId))
            throw new InvalidOperationException(
                $"{subject} names a signing profile that does not issue from this CA. {fix}");
    }

    /// <inheritdoc />
    public Task<CertificateAuthorityEntity?> ResolveCaEntityAsync(string? caLabel) => FindAddressedCaAsync(db, caLabel);

    /// <inheritdoc />
    public Task<CertificateAuthorityEntity?> ResolveCaEntityInAnyStateAsync(string? caLabel) => FindAddressedCaInAnyStateAsync(db, caLabel);

    /// <inheritdoc />
    public Task<bool> IsOutOfServiceAsync(CertificateAuthorityEntity ca) => CaServiceRule.OutOfServiceAsync(db, ca);

    /// <summary>
    /// The CA a protocol request that may issue addresses, as
    /// <see cref="FindAddressedCaInAnyStateAsync"/> finds it; null when that CA is out of service
    /// (<see cref="CaServiceRule"/>). The state is checked after the choice, so a request that names
    /// no CA while the default CA is out of service finds no CA rather than another one. Static so
    /// that paths holding only a context (the ACME EAB and challenge-type policy) resolve exactly as
    /// issuance does.
    /// </summary>
    public static async Task<CertificateAuthorityEntity?> FindAddressedCaAsync(ModularCADbContext db, string? caLabel)
    {
        var ca = await FindAddressedCaInAnyStateAsync(db, caLabel);
        return ca != null && await CaServiceRule.OutOfServiceAsync(db, ca) ? null : ca;
    }

    /// <summary>
    /// The CA a protocol request addresses, whether or not it is in service: the CA with
    /// <paramref name="caLabel"/>, disabled or not; with no label, the default CA whatever its state
    /// (an enabled one first where an old install has several), so a request that names no CA is
    /// answered by the default CA, which refuses to issue while it is out of service, and never moves
    /// to another CA. With no default, the first of <see cref="DefaultCandidates"/>.
    /// </summary>
    public static async Task<CertificateAuthorityEntity?> FindAddressedCaInAnyStateAsync(ModularCADbContext db, string? caLabel)
    {
        if (!string.IsNullOrWhiteSpace(caLabel))
            return await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Label == caLabel);
        return await db.CertificateAuthorities.AsNoTracking()
                .Where(c => c.IsDefault && !c.IsSshCa && (c.Label == null || !c.Label.StartsWith("system-")))
                .OrderByDescending(c => c.IsEnabled)
                .ThenBy(c => c.Name)
                .ThenBy(c => c.Id)
                .FirstOrDefaultAsync()
            ?? await DefaultCandidates(db.CertificateAuthorities.AsNoTracking()).FirstOrDefaultAsync();
    }

    /// <summary>
    /// The CAs a request that names no CA may resolve to, best first: enabled X.509 CAs without a
    /// reserved <c>system-</c> label, the default first, then by name and id, so that several
    /// defaults, or none, resolve to the same CA every time. Every label-less resolver uses this.
    /// </summary>
    public static IOrderedQueryable<CertificateAuthorityEntity> DefaultCandidates(IQueryable<CertificateAuthorityEntity> cas)
        => cas.Where(c => c.IsEnabled && !c.IsSshCa && (c.Label == null || !c.Label.StartsWith("system-")))
            .OrderByDescending(c => c.IsDefault)
            .ThenBy(c => c.Name)
            .ThenBy(c => c.Id);
}
