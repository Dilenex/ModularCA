using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: data only, the model is unchanged. Three changes to rows written by earlier setups,
    /// each made only where the row still holds what setup wrote, so a value an administrator
    /// changed is kept and a second run finds nothing to change:
    /// <list type="bullet">
    /// <item>The <c>Syslog.Enabled</c>, <c>EventLog.Enabled</c> and <c>Metrics.Enabled</c> feature
    /// flags are read only when the node starts, but the setup wizard seeded none of them with
    /// <c>RequiresRestart</c> and neither setup path marked metrics, so the console showed no
    /// Restart tag for them. Their <c>RequiresRestart</c> is set; nobody can change it through the
    /// API, and <c>Enabled</c> is not touched.</item>
    /// <item>The built-in IP access rule for every path no other rule covers (scope System, no CA,
    /// no protocol) is renamed from <c>System Default</c> to <c>Default</c>, as setup now names it.</item>
    /// <item>The built-in IP access rules whose description is still the one setup wrote get the
    /// one-sentence description setup now writes. The console lists the paths a rule covers in
    /// its details instead.</item>
    /// </list>
    /// </summary>
    public partial class RestartFlagsAndAccessRuleWording : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(
                """
                UPDATE "FeatureFlags"
                SET "RequiresRestart" = true
                WHERE "Name" IN ('Syslog.Enabled', 'EventLog.Enabled', 'Metrics.Enabled')
                  AND NOT "RequiresRestart";
                """);

            migrationBuilder.Sql(
                """
                UPDATE "Whitelists"
                SET "Name" = 'Default'
                WHERE "Name" = 'System Default'
                  AND "Scope" = 'System'
                  AND "IsSystemDefault"
                  AND "CertificateAuthorityId" IS NULL
                  AND "Protocol" IS NULL;
                """);

            migrationBuilder.Sql(
                """
                UPDATE "Whitelists" w
                SET "Description" = d."New"
                FROM (VALUES
                    ('Catch-all for any path without a more-specific scope. Covers SPA assets, favicons, root path, and anything uncategorized. Restricts to internal networks by default.',
                     'Decides every request that no more specific rule covers.'),
                    ('Locks the initial setup wizard to internal networks. Matches the pre-bootstrap hardcoded fallback.',
                     'Who can reach the setup wizard.'),
                    ('Blocks /api/v1/{acme,scep,est,cmp,public/ocsp,public/tsa,public/crl,public/ca} from external clients, forcing canonical short-URL use.',
                     'Who can use the long protocol addresses; clients normally use the short ones.'),
                    ('Locks the admin SPA (/admin/*) and admin API (/api/v1/admin/*) to internal networks so a public deployment cannot serve the admin console or receive admin API calls from the internet. Pairs with JWT + MFA as layered defense.',
                     'Who can reach the admin console and its API.'),
                    ('Controls access to /auth/* and /api/v1/auth/* (login, refresh, MFA). Open to all by default so remote admin login works out of the box — access to admin endpoints themselves is still gated by the Admin scope rule.',
                     'Who can sign in; the admin console keeps its own rule.'),
                    ('The relying-party portal (/public), the public info endpoint its footer reads, and the bare root (/), which only redirects to the portal. Open by default because the people it serves are outside the network by definition — someone fetching the CA certificate has no trust in this CA yet. Protocol endpoints under /api/v1/public/ are NOT covered here; they keep their own per-protocol rules. Tighten this to internal CIDRs on an air-gapped or internal-only deployment.',
                     'Who can reach the public portal, where relying parties fetch CA certificates.'),
                    ('OCSP responder must be publicly reachable so relying parties (browsers, OS trust stores) can validate certificates. Applies to every CA''s OCSP endpoint via both the /ocsp short URL and /api/v1/public/ocsp.',
                     'Who can check certificate status with every CA''s OCSP responder.'),
                    ('CRL distribution points referenced in issued certs (CDP extension) must be publicly reachable. Applies to every CA''s CRL download endpoint via both /crl/{label} and /api/v1/public/crl.',
                     'Who can download every CA''s CRL.'),
                    ('AIA-pointed CA certificate download endpoints must be publicly reachable so clients can build chains. Applies to every CA''s /ca/{label} endpoint (and /api/v1/public/ca/{label}).',
                     'Who can download every CA''s certificate, which clients need to build chains.')) AS d("Old", "New")
                WHERE w."IsSystemDefault"
                  AND w."CertificateAuthorityId" IS NULL
                  AND w."Description" = d."Old";
                """);
        }

        /// <summary>
        /// Nothing to undo. An older build reads <c>RequiresRestart</c> only to show the Restart
        /// tag, and a rule's name and description only to show them; and the rows changed cannot
        /// be told apart from ones an administrator set the same way since.
        /// </summary>
        protected override void Down(MigrationBuilder migrationBuilder)
        {
        }
    }
}
