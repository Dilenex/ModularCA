using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Startup;
using ModularCA.Auth.Authorization;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;

namespace ModularCA.API.Controllers.v1.User
{
    /// <summary>
    /// Self-service read of where ACME is offered: the CAs the caller can see that serve ACME, each
    /// with its directory URL. The public pages no longer list this, so a signed-in person finds
    /// the URL to give an ACME client here. The ACME protocol endpoints themselves are unchanged.
    /// </summary>
    [ApiController]
    [Route("api/v1/user/acme")]
    [Authorize(Policy = "CaUser")]
    [NodeRole(ProcessRole.Control)]
    public class UserAcmeController(ModularCADbContext db, SystemConfig config, IFeatureFlagService featureFlags) : ControllerBase
    {
        /// <summary>
        /// Lists the CAs the caller may request certificates from that serve ACME, each with the
        /// directory URL to give an ACME client.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Each item has <c>name</c>, <c>label</c>, <c>isDefault</c>, <c>directoryUrl</c> and
        /// <c>eabRequired</c>, ordered by name. A CA is listed when it serves ACME by the rule its
        /// directory and new-account apply (issuing: enabled, not in a disabled space and not beneath
        /// a disabled CA; not an SSH CA, not one of the system's own CAs with a
        /// <c>system-</c> label, ACME switched on in its protocol configuration), has a label to
        /// address it by, and is in a space where the caller may request certificates, by the
        /// rule <c>GET /api/v1/user/authorities</c> applies. While ACME is switched off for the
        /// instance (its feature flag) the list is empty.
        /// </para>
        /// <para>
        /// <c>directoryUrl</c> is on the public HTTPS base URL, the one the directory gives its own
        /// endpoints under. <c>eabRequired</c> says whether an ACME client must register with an
        /// external account binding at that CA, because ACME Policies requires one at every CA or
        /// the CA's own ACME configuration does; the CA's directory announces the same in its
        /// <c>meta</c>. <c>pqcOnly</c> says whether PQC Only mode applies to the CA's space or the
        /// instance, so that only a CSR for a post-quantum key is issued there and clients that make
        /// RSA or ECDSA keys (certbot, acme.sh, win-acme by default) have every order refused.
        /// </para>
        /// </remarks>
        /// <returns>The CAs that serve ACME, with their directory URLs.</returns>
        [HttpGet]
        [ProducesResponseType(typeof(List<AcmeOfferedCa>), 200)]
        public async Task<IActionResult> List()
        {
            if (!featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName("ACME")))
                return Ok(Array.Empty<object>());

            var fence = SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CertRequest);
            // A disabled CA is left out here; a CA out of service for another cause, by the policy below.
            var query = db.CertificateAuthorities.AsNoTracking()
                .Where(ca => ca.IsEnabled && !ca.IsSshCa && ca.Label != null && ca.Label != "");
            if (!fence.InstanceWide)
                query = query.Where(fence.Predicate<CertificateAuthorityEntity>(ca => ca.SpaceId));
            var candidates = await query.ToListAsync();

            var baseUrl = PublicHttpsBaseUrl();
            var pqcOnlyGuard = new ModularCA.Core.Services.PqcOnly.PqcOnlyGuard(db);
            // The CAs share few spaces: the mode is read once for each.
            var modes = new Dictionary<Guid, bool>();
            var result = new List<(string Name, object Row)>();
            foreach (var ca in candidates)
            {
                if (await AcmeCaPolicy.RefusalAsync(db, ca, HttpContext.RequestAborted) != null)
                    continue;
                var spaceKey = ca.SpaceId ?? Guid.Empty;
                if (!modes.TryGetValue(spaceKey, out var pqcOnly))
                    modes[spaceKey] = pqcOnly = await pqcOnlyGuard.InModeAsync([ca.SpaceId], HttpContext.RequestAborted) is { Found: true };
                result.Add((ca.Name, new
                {
                    name = ca.Name,
                    label = ca.Label,
                    isDefault = ca.IsDefault,
                    directoryUrl = $"{baseUrl}{AcmeCaPolicy.PathPrefix(ca.Label)}/directory",
                    eabRequired = await AcmeCaPolicy.EabRequiredAsync(
                        db, config.Acme.ExternalAccountRequired, ca.Id, HttpContext.RequestAborted),
                    pqcOnly,
                }));
            }

            return Ok(result
                .OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                .Select(r => r.Row)
                .ToList());
        }

        /// <summary>
        /// The HTTPS base URL ACME is served under: the configured public one, or, while no public
        /// domain is set, the request's own HTTPS origin (over plain HTTP, the origin the request
        /// is redirected to), as <c>/api/v1/public/info</c> reports it.
        /// </summary>
        private string PublicHttpsBaseUrl()
            => ModularCA.Core.Services.ProtocolClientAddress.HttpsBase(config, Request.IsHttps, Request.Host.ToString(), Request.Host.Host);
    }

    /// <summary>A CA that serves ACME to the caller, with the directory URL to give an ACME client.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Name">The CA's name.</param>
    /// <param name="Label">The CA's label, which its ACME URLs are under.</param>
    /// <param name="IsDefault">Whether the CA is the instance's default CA.</param>
    /// <param name="DirectoryUrl">The absolute URL of the CA's ACME directory.</param>
    /// <param name="EabRequired">Whether an ACME client must register with an external account binding at this CA.</param>
    /// <param name="PqcOnly">Whether PQC Only mode applies to this CA, so that an order for an RSA or ECDSA key is refused.</param>
    public sealed record AcmeOfferedCa(
        string Name,
        string Label,
        bool IsDefault,
        string DirectoryUrl,
        bool EabRequired,
        bool PqcOnly);
}
