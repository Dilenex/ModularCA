using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: a certificate profile may name a default validity (<c>ValidityPeriodDefault</c>), and an
    /// install that has the built-in <c>TLS Server</c> profile gets <c>TLS Server and Client</c>, the
    /// profile EST devices can re-enroll with.
    /// <para>
    /// The new column is NULL on every row, which means the maximum, so an upgraded install issues
    /// exactly as before. Nothing is backfilled; only a new install seeds defaults.
    /// </para>
    /// <para>
    /// The profile is added only from a <c>TLS Server</c> row that is still an end-entity profile
    /// bound to no space or CA and inheriting from nothing. Its validity limits, key and signature
    /// lists, CT, wildcard and expiry warning settings are copied from that row, so it never outlives
    /// it and a PQC Only install keeps its lists; its usages are serverAuth and clientAuth, and its
    /// default validity is NULL. It is linked to every signing profile <c>TLS Server</c> is linked
    /// to. Nothing is added when any profile, in any space, already has its name in any letter case
    /// (names are unique instance-wide). An empty database stays empty.
    /// </para>
    /// <para>
    /// Nothing points at the added profile: no request profile, protocol configuration, protocol
    /// default, enrollment token or Windows template is touched, so every request, renewal and new
    /// CA is handled as before. An administrator chooses it for EST (the request profile's default,
    /// or a CA's EST certificate profile) to let devices re-enroll with their certificate.
    /// </para>
    /// <para>
    /// The profile's id is derived, so a second run adds nothing. Down removes the profile (its links
    /// go with it) only when nothing refers to it, and drops the column. The names and values are
    /// frozen copies of their values as released.
    /// </para>
    /// </summary>
    public partial class TlsServerAndClientAndDefaultValidity : Migration
    {
        /// <summary>The id of the added profile, the same on every install.</summary>
        internal const string ProfileId = "md5('modularca:cert-profile:tls-server-and-client')::uuid";

        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ValidityPeriodDefault",
                table: "CertProfiles",
                type: "character varying(50)",
                maxLength: 50,
                nullable: true);

            migrationBuilder.Sql(
                $"""
                WITH src AS (
                    SELECT t.* FROM "CertProfiles" t
                    WHERE t."Name" = 'TLS Server'
                      AND NOT t."IsCaProfile"
                      AND t."SpaceId" IS NULL
                      AND t."CertificateAuthorityId" IS NULL
                      AND t."InheritsFromId" IS NULL
                      AND NOT EXISTS (SELECT 1 FROM "CertProfiles" p WHERE lower(p."Name"::text) = lower('TLS Server and Client'))
                      AND NOT EXISTS (SELECT 1 FROM "CertProfiles" p WHERE p."Id" = {ProfileId})
                ), added AS (
                    INSERT INTO "CertProfiles" (
                        "Id", "Name", "Description", "IsCaProfile", "KeyUsages", "ExtendedKeyUsages",
                        "ValidityPeriodMin", "ValidityPeriodMax", "ValidityPeriodDefault",
                        "AllowedKeyAlgorithms", "AllowedKeySizes", "AllowedSignatureAlgorithms",
                        "CreatedAt", "Revision", "UpdatedAt", "CanBeDeleted", "ProfileHash",
                        "CtEnabled", "AllowWildcard", "CtLogIds",
                        "CertificateAuthorityId", "SpaceId", "InheritsFromId", "InheritanceEnabled",
                        "ExpiryWarningPercent", "ExpiryWarningMaxWindow", "ExpiryAlertPercent", "ExpiryAlertMaxWindow",
                        "ExpiryNeverWarn", "ExpiryWarningOverridesParent")
                    SELECT {ProfileId}, 'TLS Server and Client', 'TLS certificates for server and client authentication.', false,
                        '["digitalSignature","keyEncipherment"]', '["1.3.6.1.5.5.7.3.1","1.3.6.1.5.5.7.3.2"]',
                        s."ValidityPeriodMin", s."ValidityPeriodMax", NULL,
                        s."AllowedKeyAlgorithms", s."AllowedKeySizes", s."AllowedSignatureAlgorithms",
                        now(), 0, now(), true, '',
                        s."CtEnabled", s."AllowWildcard", s."CtLogIds",
                        NULL, NULL, NULL, false,
                        s."ExpiryWarningPercent", s."ExpiryWarningMaxWindow", s."ExpiryAlertPercent", s."ExpiryAlertMaxWindow",
                        s."ExpiryNeverWarn", false
                    FROM src s
                    RETURNING "Id"
                )
                INSERT INTO "AllowedCertProfileSigningProfiles" ("Id", "CertProfileId", "SigningProfileId")
                SELECT md5('modularca:tls-server-and-client:link:' || l."SigningProfileId"::text)::uuid, a."Id", l."SigningProfileId"
                FROM added a
                CROSS JOIN (
                    SELECT DISTINCT l."SigningProfileId"
                    FROM "AllowedCertProfileSigningProfiles" l
                    JOIN src s ON s."Id" = l."CertProfileId"
                ) l;
                """);
        }

        /// <summary>
        /// Removes the added profile when nothing refers to it (one with requests, certificates or any
        /// other user stays; its signing profile links go with it), and drops the column.
        /// </summary>
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(
                $"""
                DELETE FROM "CertProfiles" p
                WHERE p."Id" = {ProfileId}
                  AND NOT EXISTS (SELECT 1 FROM "RequestProfiles" r
                                  WHERE r."DefaultCertProfileId" = p."Id"
                                     OR position(p."Id"::text in coalesce(r."AllowedCertProfileIds", '')) > 0)
                  AND NOT EXISTS (SELECT 1 FROM "CaProtocolConfigs" c WHERE c."CertProfileId" = p."Id")
                  AND NOT EXISTS (SELECT 1 FROM "ProtocolDefaults" d WHERE d."CertProfileId" = p."Id")
                  AND NOT EXISTS (SELECT 1 FROM "CertificateTemplates" m WHERE m."CertProfileId" = p."Id")
                  AND NOT EXISTS (SELECT 1 FROM "EnrollmentTokens" e WHERE e."CertProfileId" = p."Id")
                  AND NOT EXISTS (SELECT 1 FROM "CertificateRequests" q WHERE q."CertProfileId" = p."Id")
                  AND NOT EXISTS (SELECT 1 FROM "Certificates" x WHERE x."CertProfileId" = p."Id")
                  AND NOT EXISTS (SELECT 1 FROM "BulkReissueItems" b WHERE b."CertProfileId" = p."Id")
                  AND NOT EXISTS (SELECT 1 FROM "CertProfiles" c WHERE c."InheritsFromId" = p."Id")
                  AND NOT EXISTS (SELECT 1 FROM "CertificateAuthorities" a
                                  WHERE a."TsaCertProfileId" = p."Id" OR a."OcspResponderCertProfileId" = p."Id"
                                     OR a."CmpSignerCertProfileId" = p."Id");
                """);

            migrationBuilder.DropColumn(
                name: "ValidityPeriodDefault",
                table: "CertProfiles");
        }
    }
}
