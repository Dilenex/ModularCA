using DnsClient;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services.Hostnames;
using ModularCA.Database;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Msae;
using ModularCA.Shared.Signing;

namespace ModularCA.Core.Services.Msae;

/// <summary>Looks a hostname up the way a Windows client's SSPI does before it builds a service principal name.</summary>
public interface IHostNameProbe
{
    /// <summary>
    /// The canonical name the resolver returns for <paramref name="host"/>, or null when it does
    /// not resolve. When the canonical name differs from the host, the host is an alias.
    /// </summary>
    Task<string?> CanonicalNameAsync(string host, CancellationToken cancellation = default);
}

/// <summary>
/// Asks DNS what a Windows client's resolver would be told, rather than what this host's own
/// resolver says.
/// </summary>
/// <remarks>
/// The CA host resolves its own name through its hosts file and whatever resolver it was given,
/// which is not what a domain member sees; the first live check failed on a host that enrolled
/// perfectly because its hosts file spelled its name differently. A client only ever sees DNS,
/// so this probe queries the name and reads the answer: a CNAME record for the name means the
/// name is an alias of the record's target, an address record means it is canonical, and no
/// answer means it does not resolve from here, which is a warning rather than a verdict.
/// </remarks>
public sealed class DnsHostNameProbe : IHostNameProbe
{
    private readonly DnsClient.LookupClient _lookup = new(new DnsClient.LookupClientOptions { UseCache = false, ThrowDnsErrors = false, Retries = 1, Timeout = TimeSpan.FromSeconds(3) });

    /// <inheritdoc />
    public async Task<string?> CanonicalNameAsync(string host, CancellationToken cancellation = default)
    {
        var name = host.TrimEnd('.');
        try
        {
            var answers = new List<DnsClient.Protocol.DnsResourceRecord>();
            foreach (var type in new[] { DnsClient.QueryType.A, DnsClient.QueryType.AAAA })
            {
                var response = await _lookup.QueryAsync(name, type, cancellationToken: cancellation);
                if (response.HasError) continue;
                answers.AddRange(response.Answers);
            }
            var cname = answers.CnameRecords().FirstOrDefault(r => string.Equals(r.DomainName.Value.TrimEnd('.'), name, StringComparison.OrdinalIgnoreCase));
            if (cname != null) return cname.CanonicalName.Value.TrimEnd('.');
            var hasAddress = answers.ARecords().Any() || answers.AaaaRecords().Any();
            return hasAddress ? name : null;
        }
        catch (Exception ex) when (ex is DnsClient.DnsResponseException or System.Net.Sockets.SocketException or ArgumentException or OperationCanceledException or InvalidOperationException)
        {
            return null;
        }
    }
}

/// <summary>
/// Evaluates every precondition of Windows autoenrollment for one CA, in dependency order, and
/// says where each failing one is fixed.
/// </summary>
/// <remarks>
/// The preconditions live on four console pages with no visible order between them: the CA's
/// protocol card, the space's realm bindings and keys, the enrollment identity under Users, and
/// the templates. Each refuses a step out of order with its own message, so an operator learns
/// the order by hitting every refusal. This service answers all of them at once, from the same
/// data the runtime uses, so a checklist built on it is true rather than decorative. Nothing here
/// changes state. <see cref="MsaeReadiness.Ready"/> means a domain member can enroll on its own:
/// it is false while any step fails, and Kerberos switched off, which leaves Group Policy
/// autoenrollment nothing to sign in with, fails its step. The last step, what clients are given,
/// is <see cref="MsaeReadinessState.Info"/> rather than a check.
/// </remarks>
public sealed class MsaeReadinessService(
    ModularCADbContext db,
    SystemConfig config,
    IEnrollmentPrincipalAuthorizer principals,
    IProfileResolutionService profiles,
    IHostNameProbe hostNames,
    IPublicNameResolver names,
    ModularCA.Shared.Signing.ISigningService signer,
    IFeatureFlagService featureFlags,
    IssuanceValidationService validation)
{
    /// <summary>The console path of the Windows autoenrollment page's Templates tab for <paramref name="caId"/>.</summary>
    public static string TemplatesPath(Guid caId) => $"/authorities/windows/{caId}/templates";

    /// <summary>Evaluates the CA identified by <paramref name="caId"/>, or returns null when there is no such CA.</summary>
    public async Task<MsaeReadiness?> EvaluateAsync(Guid caId, CancellationToken cancellation = default)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Space).Include(c => c.Certificate)
            .FirstOrDefaultAsync(c => c.Id == caId, cancellation);
        if (ca == null) return null;

        var hasSpace = ca.SpaceId != null;
        var label = CaLabelRules.RequiredLabel(ca);
        var slug = hasSpace && !string.IsNullOrWhiteSpace(ca.Space?.Slug) ? ca.Space.Slug : null;
        // The console's scope parser resolves ?space= by slug and ?ca= by label; an id there is
        // silently dropped and the linked page opens unscoped.
        var scope = slug != null
            ? $"?space={Uri.EscapeDataString(slug)}&ca={Uri.EscapeDataString(label)}"
            : $"?ca={Uri.EscapeDataString(label)}";
        var baseUrl = config.Https.GetPublicHttpsBaseUrl();
        var result = new MsaeReadiness
        {
            CaId = ca.Id,
            CaLabel = label,
            CaName = ca.Name,
            SpaceId = hasSpace ? ca.SpaceId : null,
            CepUrl = $"{baseUrl}/msae/{label}/cep",
            PolicyId = $"{{{ca.Id.ToString().ToUpperInvariant()}}}",
            EvaluatedAt = DateTime.UtcNow,
        };
        var steps = result.Steps;

        // 1. The instance switch. With the MSAE feature flag off, every Windows request is refused
        //    at the edge whatever the CA says.
        var servedInstanceWide = featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName(MsaeEnrollmentService.Protocol));
        steps.Add(new MsaeReadinessStep
        {
            Key = "instance-enabled", Title = "Windows autoenrollment switched on for the instance",
            State = servedInstanceWide ? MsaeReadinessState.Pass : MsaeReadinessState.Fail,
            Detail = servedInstanceWide
                ? "The instance serves Windows autoenrollment."
                : "Windows autoenrollment is switched off for the whole instance, so every Windows request is refused before it reaches a CA. A system administrator turns it on under Settings, Features.",
            Fix = servedInstanceWide ? null : new MsaeReadinessFix { Label = "Open Settings, Features", Path = "/settings?tab=Features" },
        });

        // 2. The signer. Every step below assumes a CA that can sign; a locked signer holds no
        // usable key, an unreachable one cannot be asked, and the enrollment endpoints refuse
        // until it is unlocked and answering.
        var signerHealth = await signer.HealthAsync(cancellation);
        var signerUnreachable = signerHealth.Backend == SignerHealth.UnreachableBackend;
        steps.Add(new MsaeReadinessStep
        {
            Key = "signer", Title = signerUnreachable ? "The signer is reachable" : "The signer is unlocked",
            State = signerHealth.Unlocked ? MsaeReadinessState.Pass : MsaeReadinessState.Fail,
            Detail = signerHealth.Unlocked
                ? $"The signer holds {signerHealth.KeyCount} key(s) on the {signerHealth.Backend} backend."
                : signerUnreachable
                    ? "The signer is unreachable; nothing can be issued and the enrollment endpoints answer 503 until the node reconnects to it. Check that the signer unit is running and that Signer.Endpoint, the client certificate and the pins match on both sides."
                    : "The signer has not unlocked its keystore; nothing can be issued and the enrollment endpoints answer 503 until it does. Check the node's startup log for the keystore load.",
        });

        // 3. The protocol card.
        var msae = await db.CaProtocolConfigs.AsNoTracking()
            .FirstOrDefaultAsync(p => p.CaId == ca.Id && p.Protocol == MsaeEnrollmentService.Protocol, cancellation);
        var protocolFix = new MsaeReadinessFix { Label = "Open Protocol Config", Path = $"/authorities/protocols{scope}" };
        var service = await CaServiceRule.StatusAsync(db, ca, cancellation);
        if (service.OutOfService)
        {
            steps.Add(new MsaeReadinessStep
            {
                Key = "msae-enabled", Title = "Windows autoenrollment turned on for this CA", State = MsaeReadinessState.Fail,
                Detail = service.Cause == CaServiceCause.Disabled
                    ? "This CA is disabled, so every Windows request is refused. Enable it on its page."
                    : $"{service.Sentence(causeVisible: false)} Every Windows request is refused until it issues again; its page says why.",
                Fix = new MsaeReadinessFix { Label = "Open the CA", Path = $"/authorities/manage/{ca.Id}" },
            });
        }
        else if (msae == null || !msae.IsEnabled)
        {
            steps.Add(new MsaeReadinessStep
            {
                Key = "msae-enabled", Title = "Windows autoenrollment turned on for this CA", State = MsaeReadinessState.Fail,
                Detail = msae == null ? "This CA has no Windows autoenrollment settings yet; turning it on creates them." : "Windows autoenrollment is turned off for this CA.",
                Fix = protocolFix,
            });
        }
        else
        {
            steps.Add(new MsaeReadinessStep { Key = "msae-enabled", Title = "Windows autoenrollment turned on for this CA", State = MsaeReadinessState.Pass, Detail = "This CA serves Windows autoenrollment." });
        }

        // 4. Profiles the CA issues with when a request names no template.
        var missing = new List<string>();
        if (msae?.SigningProfileId == null) missing.Add("signing profile");
        if (msae?.CertProfileId == null) missing.Add("certificate profile");
        // The policy service resolves these profiles first, so a signing profile of another CA
        // certificate refuses the whole policy request, templates or not.
        var foreignSigning = msae?.SigningProfileId is Guid signingId
            && !ProtocolRunnability.SigningProfileIssuesFrom(
                await db.SigningProfiles.AsNoTracking().Where(p => p.Id == signingId).Select(p => p.IssuerId).FirstOrDefaultAsync(cancellation), ca.CertificateId);
        var profilesPass = missing.Count == 0 && !foreignSigning;
        steps.Add(new MsaeReadinessStep
        {
            Key = "profiles", Title = "Signing and certificate profiles assigned",
            State = profilesPass ? MsaeReadinessState.Pass : MsaeReadinessState.Fail,
            Detail = missing.Count > 0
                ? $"The CA's Windows autoenrollment settings have no {string.Join(" and no ", missing)}; enrollment fails at issuance without them."
                : foreignSigning
                    ? "The signing profile in the CA's Windows autoenrollment settings does not issue from this CA's current certificate, so every Windows request is refused. Choose one of the CA's own signing profiles."
                    : "Requests that name no template issue with the CA's Windows autoenrollment profiles.",
            Fix = profilesPass ? null : protocolFix,
        });

        // 5. PQC Only. The policy service offers RSA templates only and the mode refuses every
        //    classical key, so in a scope in the mode no Windows client enrolls on its own.
        steps.Add(await PqcOnlyStepAsync(ca, hasSpace, cancellation));

        // 6. Realm bindings on the space, or on the instance for an instance CA.
        var realms = await db.KerberosRealms.AsNoTracking().Include(r => r.Keys).Include(r => r.EnrollmentUser)
            .Where(r => r.SpaceId == ca.SpaceId).OrderBy(r => r.Realm).ToListAsync(cancellation);
        var enabledRealms = realms.Where(r => r.IsEnabled).ToList();
        result.Realms = enabledRealms.Select(r => new MsaeReadinessRealm { Id = r.Id, Realm = r.Realm, DnsDomain = r.DnsDomain, ServicePrincipal = r.ServicePrincipal }).ToList();

        // The URL a forest's clients are pointed at is built from the name in its binding's service
        // principal when that is a name this service is known by, else the public domain. The
        // first enabled binding's URL is the headline; others are listed when they differ.
        var advertised = new Dictionary<Guid, string>();
        foreach (var realm in enabledRealms)
            advertised[realm.Id] = $"{names.BaseUrlForServicePrincipal(realm.ServicePrincipal)}/msae/{label}/cep";
        if (enabledRealms.Count > 0)
            result.CepUrl = advertised[enabledRealms[0].Id];
        var realmFix = hasSpace
            ? new MsaeReadinessFix { Label = "Open the space's Kerberos realms", Path = $"/spaces/{ca.SpaceId}?tab=kerberos" }
            : new MsaeReadinessFix { Label = "Open the instance's Kerberos realms", Path = "/spaces?tab=kerberos" };
        var owner = hasSpace ? "space" : "instance";
        steps.Add(new MsaeReadinessStep
        {
            Key = "realms", Title = $"An Active Directory forest is bound to the {owner}",
            State = enabledRealms.Count > 0 ? MsaeReadinessState.Pass : MsaeReadinessState.Fail,
            Detail = enabledRealms.Count > 0
                ? $"{enabledRealms.Count} enabled binding{(enabledRealms.Count == 1 ? "" : "s")}."
                : realms.Count > 0 ? $"Every binding on the {owner} is disabled." : $"No forest is bound to this CA's {owner}; tickets from any forest are refused.",
            Items = realms.Select(r => $"{r.Realm}: {(r.IsEnabled ? "enabled" : "disabled")}, service principal {r.ServicePrincipal}").ToList(),
            Fix = enabledRealms.Count > 0 ? null : realmFix,
        });

        // 7. Keys per realm.
        var now = DateTime.UtcNow;
        var keyItems = new List<string>();
        var keyState = enabledRealms.Count == 0 ? MsaeReadinessState.Skip : MsaeReadinessState.Pass;
        foreach (var realm in enabledRealms)
        {
            var live = realm.Keys.Where(k => k.RetireAfter == null || k.RetireAfter > now).ToList();
            if (live.Count == 0)
            {
                keyState = MsaeReadinessState.Fail;
                keyItems.Add($"{realm.Realm}: no live key; every ticket is refused as Invalid.");
                continue;
            }
            var versions = string.Join(", ", live.Select(k => k.Kvno).Distinct().OrderBy(v => v));
            var retiring = live.Count(k => k.RetireAfter != null);
            var seen = realm.LastUsedAt.HasValue ? $"last ticket accepted {realm.LastUsedAt:yyyy-MM-dd HH:mm} UTC" : "no ticket accepted yet";
            keyItems.Add($"{realm.Realm}: key version{(live.Select(k => k.Kvno).Distinct().Count() == 1 ? "" : "s")} {versions}{(retiring > 0 ? $" ({retiring} retiring)" : "")}; {seen}.");
        }
        steps.Add(new MsaeReadinessStep
        {
            Key = "realm-keys", Title = "Each bound forest has a live key",
            State = keyState,
            Detail = keyState switch
            {
                MsaeReadinessState.Skip => "No enabled forest to check.",
                MsaeReadinessState.Fail => "A forest without a live key cannot have its tickets decrypted.",
                _ => "Tickets from every enabled forest can be decrypted.",
            },
            Items = keyItems,
            Fix = keyState == MsaeReadinessState.Fail ? realmFix : null,
        });

        // 8. Enrollment identity per realm: exists, active, may enroll on this CA.
        var idItems = new List<string>();
        var idState = enabledRealms.Count == 0 ? MsaeReadinessState.Skip : MsaeReadinessState.Pass;
        foreach (var realm in enabledRealms)
        {
            var user = realm.EnrollmentUser;
            if (user == null)
            {
                idState = MsaeReadinessState.Fail;
                idItems.Add($"{realm.Realm}: the enrollment identity no longer exists.");
                continue;
            }
            if (!user.IsActive)
            {
                idState = MsaeReadinessState.Fail;
                idItems.Add($"{realm.Realm}: {user.Username} is disabled.");
                continue;
            }
            if (!await principals.MayEnrollAsync(user.Username, ca.Id))
            {
                idState = MsaeReadinessState.Fail;
                idItems.Add($"{realm.Realm}: {user.Username} holds no enrollment right on {ca.Name}; every request is refused as unauthorized.");
                continue;
            }
            idItems.Add($"{realm.Realm}: acts as {user.Username}{(user.IsServiceIdentity ? " (service identity)" : "")}, may enroll on {ca.Name}.");
        }
        steps.Add(new MsaeReadinessStep
        {
            Key = "enrollment-identity", Title = "Each forest's enrollment identity may enroll on this CA",
            State = idState,
            Detail = idState switch
            {
                MsaeReadinessState.Skip => "No enabled forest to check.",
                MsaeReadinessState.Fail => "Tickets would be accepted and then refused at authorization.",
                _ => "Accepted tickets act as an identity that may request certificates here.",
            },
            Items = idItems,
            Fix = idState == MsaeReadinessState.Fail ? new MsaeReadinessFix { Label = "Open Users", Path = $"/users?tab=service-identities{(slug != null ? $"&space={Uri.EscapeDataString(slug)}" : "")}" } : null,
        });

        // 9. Authentication modes. Group Policy autoenrollment signs in with the machine's (or
        //    user's) Kerberos ticket and has no username to give, so without Kerberos nothing
        //    enrolls on its own: a failure, whatever username authentication allows.
        var kerberos = msae?.MsaeAllowKerberos == true;
        var username = msae?.MsaeAllowUsernameToken ?? true;
        steps.Add(new MsaeReadinessStep
        {
            Key = "auth-modes", Title = "Domain members may sign in with Kerberos",
            State = kerberos ? MsaeReadinessState.Pass : MsaeReadinessState.Fail,
            Detail = kerberos
                ? "Domain members authenticate with their own Kerberos tickets; no credential is configured on clients."
                : username
                    ? "Only username authentication is on. Group Policy autoenrollment cannot supply a username, so machines do not enroll on their own until Kerberos is allowed."
                    : "Neither authentication mode is on; no client can enroll.",
            Fix = kerberos ? null : (enabledRealms.Count > 0 ? protocolFix : realmFix),
        });

        // 10. Templates: every enabled template with an OID is offered to Windows, unless the policy
        //     service has to leave it out. One that can be enrolled is enough; the others are named.
        var templates = await db.CertificateTemplates.AsNoTracking()
            .Include(t => t.SigningProfile).Include(t => t.CertProfile)
            .Where(t => t.CaId == ca.Id && t.IsEnabled)
            .OrderBy(t => t.Name).ToListAsync(cancellation);
        var tplItems = new List<string>();
        var offered = 0;
        var waits = false;
        HashSet<Guid>? usable = null;
        foreach (var t in templates)
        {
            var notes = new List<string>();
            // Enrollment holds a template's certificate profile to its request profile (MCA-CFG-022).
            string? pairRefusal = null;
            if (t.RequestProfileId is Guid pairRequest)
            {
                usable ??= await ModularCA.Core.Helpers.RequestProfileCertProfiles.UsableIdsAsync(db, ca.Id, ca.SpaceId, cancellation);
                pairRefusal = (await ModularCA.Core.Helpers.RequestProfileCertProfiles.CheckAsync(db, pairRequest, t.CertProfileId, usable, cancellation)).Refusal;
            }
            if (await WhyTemplateNotOfferedAsync(t, ca, cancellation) is string why)
                notes.Add(why);
            else if (pairRefusal != null)
                notes.Add($"every enrollment under it is refused: {pairRefusal} Choose an allowed certificate profile on the template");
            else
                offered++;
            if (t.RequestProfileId.HasValue)
            {
                var effective = await profiles.ResolveRequestProfileAsync(t.RequestProfileId.Value);
                if (effective.RequireApproval)
                {
                    notes.Add("request profile requires approval, so every enrollment waits in the approval queue");
                    waits = true;
                }
            }
            tplItems.Add($"{t.Name} (v{t.MsaeMajorVersion}.{t.MsaeMinorVersion}){(notes.Count > 0 ? ": " + string.Join("; ", notes) : "")}");
        }
        var tplState = offered == 0 ? MsaeReadinessState.Fail
            : offered < templates.Count || waits ? MsaeReadinessState.Warn
            : MsaeReadinessState.Pass;
        steps.Add(new MsaeReadinessStep
        {
            Key = "templates", Title = "At least one template can be enrolled",
            State = tplState,
            Detail = templates.Count == 0
                ? "No template of this CA is enabled; the policy service lists nothing to enroll."
                : offered == 0
                    ? "No enabled template can be enrolled by a Windows client. Each says why."
                    : offered < templates.Count
                        ? $"{offered} of {templates.Count} enabled templates can be enrolled. Each of the others says why not."
                        : $"{templates.Count} template{(templates.Count == 1 ? "" : "s")} listed by the policy service.",
            Items = tplItems,
            Fix = tplState == MsaeReadinessState.Pass ? null : new MsaeReadinessFix { Label = "Open Templates", Path = TemplatesPath(ca.Id) + scope },
        });

        // 11. The name clients reach the CA by, and the name the forest issues tickets for. The
        //    service principal must name the public hostname, and it must resolve canonically.
        var publicHost = PublicNameResolver.Normalize(config.Https.PublicDomain);
        var hostItems = new List<string>();
        MsaeReadinessState hostState;
        MsaeReadinessFix? hostFix = null;
        if (publicHost == null)
        {
            hostState = MsaeReadinessState.Fail;
            hostItems.Add("No public hostname is configured, so the policy service cannot advertise a URL clients can reach.");
            hostFix = new MsaeReadinessFix { Label = "Open Settings", Path = "/settings?tab=General" };
        }
        else
        {
            hostState = MsaeReadinessState.Pass;
            var toProbe = new List<string>();
            if (enabledRealms.Count == 0) toProbe.Add(publicHost);
            foreach (var realm in enabledRealms)
            {
                var spnHost = PublicNameResolver.HostFromServicePrincipal(realm.ServicePrincipal) ?? realm.ServicePrincipal;
                var known = names.Resolve(spnHost);
                if (known == null)
                {
                    hostState = MsaeReadinessState.Fail;
                    hostItems.Add($"{realm.Realm}: the service principal names {spnHost}, which is not the public hostname {publicHost}; the forest issues tickets for a name this service is not called by.");
                    hostFix ??= realmFix;
                    continue;
                }
                if (!toProbe.Contains(known)) toProbe.Add(known);
            }
            foreach (var name in toProbe)
            {
                var canonical = await hostNames.CanonicalNameAsync(name, cancellation);
                if (canonical == null)
                {
                    if (hostState == MsaeReadinessState.Pass) hostState = MsaeReadinessState.Warn;
                    hostItems.Add($"{name} does not resolve from this host. Clients in the forest resolve through their own DNS, so this may still work, but it cannot be checked from here.");
                }
                else if (!string.Equals(canonical.TrimEnd('.'), name.TrimEnd('.'), StringComparison.OrdinalIgnoreCase))
                {
                    hostState = MsaeReadinessState.Fail;
                    hostItems.Add($"{name} is an alias of {canonical}. Windows canonicalises the name before asking for a ticket, asks for HTTP/{canonical}, and falls back to NTLM. Publish {name} as an A record, or register HTTP/{canonical} on the service account as well.");
                    hostFix ??= realmFix;
                }
                else
                {
                    hostItems.Add($"{name} resolves as a canonical name; tickets are requested for HTTP/{name}.");
                }
            }
        }
        steps.Add(new MsaeReadinessStep
        {
            Key = "hostname", Title = "Clients and the forest agree on the CA's name",
            State = hostState,
            Detail = hostState == MsaeReadinessState.Pass
                ? "The service principal names a hostname this service is called by, and the name is canonical."
                : "Kerberos tickets are issued for a name; when the name clients use differs from the one registered, authentication silently falls back to NTLM and is refused.",
            Items = hostItems,
            Fix = hostState == MsaeReadinessState.Pass ? null : (hostFix ?? realmFix),
        });

        // 12. What the client needs: information, not a check.
        steps.Add(new MsaeReadinessStep
        {
            Key = "client-policy", Title = "Clients point at this policy service",
            State = MsaeReadinessState.Info,
            Detail = "Register the policy server on each domain member, or push it by Group Policy; the space's root CA must be trusted on the client.",
            Items =
            [
                $"Policy server URL: {result.CepUrl}",
                .. enabledRealms.Where(r => advertised[r.Id] != result.CepUrl).Select(r => $"Policy server URL for {r.Realm}: {advertised[r.Id]}"),
                $"Policy id: {result.PolicyId}",
                "Authentication: Windows integrated (Kerberos)",
                "Group Policy: Certificate Services Client - Certificate Enrollment Policy, then Auto-Enrollment enabled with renew and update.",
            ],
        });

        result.Ready = steps.All(s => s.State is not (MsaeReadinessState.Fail or MsaeReadinessState.Blocked));
        return result;
    }

    /// <summary>
    /// Why no Windows client can enroll under enabled template <paramref name="t"/> (its profiles
    /// loaded), or null when one can: it has no OID yet, or one Windows cannot read; its signing
    /// profile does not issue from the CA; its certificate profile is one the system keeps for its
    /// own certificates; or the policy service leaves it out.
    /// </summary>
    private async Task<string?> WhyTemplateNotOfferedAsync(
        ModularCA.Shared.Entities.CertificateTemplateEntity t, ModularCA.Shared.Entities.CertificateAuthorityEntity ca, CancellationToken cancellation)
    {
        if (t.MsaeTemplateOid == null)
            return "not offered to Windows yet; saving it gives it the OID it is offered under";
        if (!MsaeTemplateOids.IsValid(t.MsaeTemplateOid))
            return "OID unreadable by Windows; the template is invisible to clients";
        if (!ProtocolRunnability.SigningProfileIssuesFrom(t.SigningProfile?.IssuerId, ca.CertificateId))
            return "its signing profile does not issue from this CA";
        if (t.CertProfile != null && await InfrastructureCertProfiles.WhyInfrastructureAsync(db, t.CertProfile, cancellation) != null)
            return "its certificate profile is kept for the system's own certificates; choose one for end-entity certificates";
        return XcepPolicyService.WhyNotOffered(await profiles.ResolveCertProfileAsync(t.CertProfileId), t.SigningProfile!.AllowedEKUs, validation,
            await new ModularCA.Core.Services.PqcOnly.PqcOnlyGuard(db).InModeAsync([ca.SpaceId], cancellation) is { Found: true });
    }

    /// <summary>
    /// Whether PQC Only leaves Windows clients able to enroll from <paramref name="ca"/>, whose
    /// certificate must be loaded. Outside the mode it passes. In it, the step is
    /// <see cref="MsaeReadinessState.Blocked"/> either way, not a step to take on the readiness
    /// page: a CA whose key or chain is classical issues nothing, and a post-quantum CA refuses the
    /// RSA keys the policy service asks Windows clients for (<see cref="XcepPolicyService"/> offers
    /// RSA templates only), so only a request carrying a post-quantum key, under a template whose
    /// certificate profile accepts one, is issued. A blocked step's title says what is wrong, and
    /// its detail names once where the mode is set: the instance when the instance puts the CA in
    /// the mode (with the space too when both do), else the CA's space; its fix opens that place,
    /// Settings or the space's page.
    /// </summary>
    private async Task<MsaeReadinessStep> PqcOnlyStepAsync(ModularCA.Shared.Entities.CertificateAuthorityEntity ca, bool hasSpace, CancellationToken cancellation)
    {
        var guard = new ModularCA.Core.Services.PqcOnly.PqcOnlyGuard(db);
        if (await guard.InModeAsync([ca.SpaceId], cancellation) is not { } mode)
        {
            var scopeName = hasSpace ? $"space '{ca.Space?.Name}'" : "the instance";
            return new MsaeReadinessStep
            {
                Key = "pqc-only", Title = "PQC Only leaves Windows keys usable", State = MsaeReadinessState.Pass,
                Detail = $"PQC Only is off for {scopeName}, so the RSA keys Windows clients generate are accepted.",
            };
        }
        var stops = ca.Certificate == null || await guard.ChainFindingAsync(ca.Certificate, cancellation) is not null;
        var byInstance = mode.IsPqcOnlyByInstance || mode.SpaceId == null;
        var scope = ModularCA.Core.Services.PqcOnly.PqcOnlyWhereSet.Describe(mode);
        var fix = byInstance
            ? new MsaeReadinessFix { Label = "Open PQC Only in Settings", Path = "/settings?tab=Certificates" }
            : new MsaeReadinessFix { Label = "Open the space", Path = $"/spaces/{mode.SpaceId}" };
        return new MsaeReadinessStep
        {
            Key = "pqc-only",
            Title = stops ? "PQC Only stops this CA from issuing" : "PQC Only refuses the keys Windows clients use",
            State = MsaeReadinessState.Blocked,
            Detail = stops
                ? $"PQC Only is on for {scope}, and this CA's key or a CA above it is classical, so it issues nothing and every Windows request is refused."
                : ProtocolRunnability.PqcOnlyMsaeAdvisory(scope)
                    + " The policy service offers Windows clients RSA templates only, so Group Policy autoenrollment cannot enroll here while PQC Only is on.",
            Fix = fix,
        };
    }
}
