using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: from this release the Admin, Auth (sign-in), Setup and Public areas of the IP access
    /// lists fall back to the System catch-all when they have no enabled rule of their own. Before,
    /// such an area was covered by no rule at all, which let every address in. So that no area
    /// closes silently on upgrade, each of the four that has no enabled rule gets one that admits
    /// every address (<c>0.0.0.0/0</c> and <c>::/0</c>), which is what it did before:
    /// <list type="bullet">
    /// <item>An area with disabled rules has one of them enabled with that list, the system
    /// default first, else the oldest. Its description says the upgrade opened it and keeps the
    /// previous description after it.</item>
    /// <item>An area with no row at all gets one, named and flagged as the bootstrap seeder names
    /// and flags it. This happens only when the table already has rows: on a fresh database it is
    /// empty, and the seeder, which skips a table that has any row, fills it later.</item>
    /// </list>
    /// Only rows with no CA and no protocol count, since only those are the area's own rules to the
    /// matcher, and an area can hold several (the unique index treats NULLs as distinct). An area
    /// with any enabled rule is left alone. Data only; the model is unchanged.
    /// </summary>
    public partial class IpAccessAreasKeptOpen : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(
                """
                WITH target AS (
                    SELECT DISTINCT ON (w."Scope") w."Id"
                    FROM "Whitelists" w
                    WHERE w."Scope" IN ('Admin', 'Auth', 'Setup', 'Public')
                      AND w."CertificateAuthorityId" IS NULL
                      AND w."Protocol" IS NULL
                      AND NOT EXISTS (
                          SELECT 1 FROM "Whitelists" e
                          WHERE e."Scope" = w."Scope"
                            AND e."CertificateAuthorityId" IS NULL
                            AND e."Protocol" IS NULL
                            AND e."IsEnabled")
                    ORDER BY w."Scope", w."IsSystemDefault" DESC, w."CreatedAt", w."Id"
                )
                UPDATE "Whitelists" u
                SET "IsEnabled" = true,
                    "Cidrs" = '["0.0.0.0/0","::/0"]',
                    "Description" = left(
                        'Opened by the upgrade to 0.5.0: this rule was disabled, which let every address in.'
                            || coalesce(' Previous description: ' || nullif(btrim(u."Description"), ''), ''),
                        500),
                    "UpdatedAt" = now()
                FROM target t
                WHERE u."Id" = t."Id";
                """);

            migrationBuilder.Sql(
                """
                INSERT INTO "Whitelists" (
                    "Id", "Name", "Description", "Scope", "CertificateAuthorityId", "Protocol",
                    "Cidrs", "IsEnabled", "IsSystemDefault", "CreatedAt", "UpdatedAt")
                SELECT gen_random_uuid(), a."Name",
                    'Opened by the upgrade to 0.5.0: this area had no rule, which let every address in.',
                    a."Scope", NULL, NULL,
                    '["0.0.0.0/0","::/0"]', true, true, now(), now()
                FROM (VALUES
                    ('Admin', 'Admin Surface'),
                    ('Auth', 'Auth Endpoints'),
                    ('Setup', 'Setup Wizard'),
                    ('Public', 'Public Portal')) AS a("Scope", "Name")
                WHERE EXISTS (SELECT 1 FROM "Whitelists")
                  AND NOT EXISTS (
                      SELECT 1 FROM "Whitelists" w
                      WHERE w."Scope" = a."Scope"
                        AND w."CertificateAuthorityId" IS NULL
                        AND w."Protocol" IS NULL
                        AND w."IsEnabled");
                """);
        }

        /// <summary>
        /// Nothing to undo. An older build lets every address into an area whose rule admits every
        /// address, as it did when the area had no enabled rule, so the rows <c>Up</c> opened or
        /// added give the same answers there; and they cannot be told apart from rules an
        /// administrator set to any address since.
        /// </summary>
        protected override void Down(MigrationBuilder migrationBuilder)
        {
        }
    }
}
