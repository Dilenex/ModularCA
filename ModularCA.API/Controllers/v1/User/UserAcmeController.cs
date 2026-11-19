using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Startup;
using ModularCA.Auth.Authorization;
using ModularCA.Core.Services.Acme;
using ModularCA.Core.Services.Hostnames;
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
        /// Lists the CAs that serve ACME and that the caller may see, as
        /// <c>[{ name, label, isDefault, directoryUrl, eabRequired }]</c> ordered by name. A CA is listed when
        /// ACME is switched on instance-wide (the <c>ACME.Enabled</c> feature flag), the CA serves
        /// ACME by the rule its directory applies (<see cref="AcmeCaPolicy.RefusalAsync"/>: enabled,
        /// not an SSH CA, no reserved <c>system-</c> label, an enabled ACME configuration), it has
        /// a label to address it by, and its space is inside the caller's <see cref="SpaceFence"/>
        /// for requesting certificates, the rule <c>/api/v1/user/authorities</c> applies. With the
        /// flag off the list is empty. <c>directoryUrl</c> is built from the public HTTPS base URL,
        /// the one the directory advertises its own endpoints under. <c>eabRequired</c> says
        /// whether an ACME client must register with an external account binding at that CA, by
        /// the rule new-account enforces (<see cref="AcmeCaPolicy.EabRequiredAsync"/>): the
        /// instance-wide setting or the CA's own. The directory's <c>meta</c> reports only the
        /// instance-wide one.
        /// </summary>
        [HttpGet]
        public async Task<IActionResult> List()
        {
            if (!featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName("ACME")))
                return Ok(Array.Empty<object>());

            var fence = SpaceFence.From(HttpContext, ModularCA.Shared.Authorization.Capabilities.CertRequest);
            var query = db.CertificateAuthorities.AsNoTracking()
                .Where(ca => ca.IsEnabled && !ca.IsSshCa && ca.Label != null && ca.Label != "");
            if (!fence.InstanceWide)
                query = query.Where(fence.Predicate<CertificateAuthorityEntity>(ca => ca.SpaceId));
            var candidates = await query.ToListAsync();

            var baseUrl = PublicHttpsBaseUrl();
            var result = new List<(string Name, object Row)>();
            foreach (var ca in candidates)
            {
                if (await AcmeCaPolicy.RefusalAsync(db, ca, HttpContext.RequestAborted) != null)
                    continue;
                result.Add((ca.Name, new
                {
                    name = ca.Name,
                    label = ca.Label,
                    isDefault = ca.IsDefault,
                    directoryUrl = $"{baseUrl}{AcmeCaPolicy.PathPrefix(ca.Label)}/directory",
                    eabRequired = await AcmeCaPolicy.EabRequiredAsync(
                        db, config.Acme.ExternalAccountRequired, ca.Id, HttpContext.RequestAborted),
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
        {
            if (!string.IsNullOrWhiteSpace(config.Https.PublicDomain))
                return config.Https.GetPublicHttpsBaseUrl();
            return Request.IsHttps
                ? $"https://{Request.Host}"
                : HttpsRedirectTarget.Build(Request.Host.Host, string.Empty, config);
        }
    }
}
