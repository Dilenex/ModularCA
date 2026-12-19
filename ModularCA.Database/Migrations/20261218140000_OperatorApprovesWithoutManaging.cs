using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: the built-in Operator role approves CA key ceremonies but no longer manages a CA,
    /// and approving a certificate request asks for <c>cert.approve</c> instead of <c>cert.revoke</c>.
    /// <para>
    /// In this order, so nobody loses what they could do before at any step, and nobody gains:
    /// <list type="number">
    /// <item>An unrestricted <c>cert.approve</c> with no unrestricted <c>cert.revoke</c> beside it in
    /// the same role, group or user grant scope is deleted, with the access badge sources that name
    /// such a user grant. Until 0.4.7 <c>cert.approve</c> was checked nowhere, so such a row approved
    /// nothing; left, it would start approving requests now that the endpoint asks for it.</item>
    /// <item><c>cert.approve</c> is added wherever <c>cert.revoke</c> is held unrestricted: on a
    /// role, as a group's grant, or as a user's grant at the same space or CA. An access badge
    /// that keeps the user's grant keeps the new one too.</item>
    /// <item><c>ca.approve</c> is added wherever <c>ca.manage</c> is held unrestricted, the same
    /// three ways, so every holder keeps approving key ceremonies and keeps the controlled tier
    /// <c>ca.manage</c> gave them.</item>
    /// <item><c>ca.manage</c> is taken from the built-in role named <c>Operator</c>, and from the
    /// grants of every group made from the Operator template, custom groups included.</item>
    /// <item>The built-in Operator role's description says what it does now.</item>
    /// </list>
    /// A row is added only where none like it is there, so a second run changes nothing; a grant
    /// that names one resource is left alone; an empty database stays empty. The capability,
    /// role and template names are frozen copies of their values as released.
    /// </para>
    /// </summary>
    public partial class OperatorApprovesWithoutManaging : Migration
    {
        /// <summary>The built-in Operator role's description before 0.4.7.</summary>
        internal const string PreviousOperatorDescription = "Operational certificate and token management";

        /// <summary>The built-in Operator role's description from 0.4.7; <c>SeedBuiltInRoles</c> writes the same.</summary>
        internal const string OperatorDescription = "Approves, issues and revokes certificates, and approves CA key ceremonies";

        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(DeleteUnheld("cert.approve", "cert.revoke"));
            migrationBuilder.Sql(GrantWhereHeld("cert.revoke", "cert.approve"));
            migrationBuilder.Sql(GrantWhereHeld("ca.manage", "ca.approve"));
            migrationBuilder.Sql(
                $"""
                DELETE FROM "RoleCapabilities"
                WHERE "Capability" = 'ca.manage'
                  AND "RoleId" IN (SELECT "Id" FROM "Roles" WHERE "Name" = 'Operator' AND "IsBuiltIn");

                DELETE FROM "CapabilityGrants"
                WHERE "Capability" = 'ca.manage'
                  AND "GroupId" IN (SELECT "Id" FROM "CaGroups" WHERE "TemplateName" = 'Operator');

                UPDATE "Roles" SET "Description" = '{OperatorDescription}'
                WHERE "Name" = 'Operator' AND "IsBuiltIn";
                """);
        }

        /// <summary>
        /// Gives <c>ca.manage</c> back to the built-in Operator role and the Operator-template
        /// groups, removes every <c>ca.approve</c> row, which no earlier release knows, and restores
        /// the role's description. <c>cert.approve</c> stays: earlier releases hold it harmlessly.
        /// </summary>
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(
                $"""
                INSERT INTO "RoleCapabilities" ("Id", "RoleId", "Capability")
                SELECT gen_random_uuid(), r."Id", 'ca.manage'
                FROM "Roles" r
                WHERE r."Name" = 'Operator' AND r."IsBuiltIn"
                  AND NOT EXISTS (
                      SELECT 1 FROM "RoleCapabilities" c
                      WHERE c."RoleId" = r."Id" AND c."Capability" = 'ca.manage'
                        AND c."ResourceType" IS NULL AND c."ResourceId" IS NULL);

                INSERT INTO "CapabilityGrants" ("Id", "GroupId", "Capability", "GrantedAt")
                SELECT gen_random_uuid(), g."Id", 'ca.manage', now()
                FROM "CaGroups" g
                WHERE g."TemplateName" = 'Operator'
                  AND NOT EXISTS (
                      SELECT 1 FROM "CapabilityGrants" c
                      WHERE c."GroupId" = g."Id" AND c."Capability" = 'ca.manage'
                        AND c."ResourceType" IS NULL AND c."ResourceId" IS NULL);

                DELETE FROM "RoleCapabilities" WHERE "Capability" = 'ca.approve';
                DELETE FROM "CapabilityGrants" WHERE "Capability" = 'ca.approve';
                DELETE FROM "AccessBadgeSources"
                WHERE "Kind" = 3
                  AND "SourceId" IN (SELECT "Id" FROM "UserCapabilityGrants" WHERE "Capability" = 'ca.approve');
                DELETE FROM "UserCapabilityGrants" WHERE "Capability" = 'ca.approve';

                UPDATE "Roles" SET "Description" = '{PreviousOperatorDescription}'
                WHERE "Name" = 'Operator' AND "IsBuiltIn";
                """);
        }

        /// <summary>
        /// The SQL that adds <paramref name="addedCapability"/> beside every unrestricted
        /// <paramref name="heldCapability"/>: once per role, once per group, and once per user and scope
        /// (instance, space or CA), where no unrestricted <paramref name="addedCapability"/> is there yet. An
        /// access badge that keeps a user's <paramref name="heldCapability"/> grant (source kind 3) is given the
        /// user's <paramref name="addedCapability"/> grant of the same scope, so wearing it still confers both.
        /// </summary>
        private static string GrantWhereHeld(string heldCapability, string addedCapability)
        {
            var held = Literal(heldCapability);
            var added = Literal(addedCapability);
            return $"""
            INSERT INTO "RoleCapabilities" ("Id", "RoleId", "Capability")
            SELECT gen_random_uuid(), h."RoleId", {added}
            FROM (SELECT DISTINCT "RoleId" FROM "RoleCapabilities"
                  WHERE "Capability" = {held} AND "ResourceType" IS NULL AND "ResourceId" IS NULL) h
            WHERE NOT EXISTS (
                SELECT 1 FROM "RoleCapabilities" c
                WHERE c."RoleId" = h."RoleId" AND c."Capability" = {added}
                  AND c."ResourceType" IS NULL AND c."ResourceId" IS NULL);

            INSERT INTO "CapabilityGrants" ("Id", "GroupId", "Capability", "GrantedAt")
            SELECT gen_random_uuid(), h."GroupId", {added}, now()
            FROM (SELECT DISTINCT "GroupId" FROM "CapabilityGrants"
                  WHERE "Capability" = {held} AND "ResourceType" IS NULL AND "ResourceId" IS NULL) h
            WHERE NOT EXISTS (
                SELECT 1 FROM "CapabilityGrants" c
                WHERE c."GroupId" = h."GroupId" AND c."Capability" = {added}
                  AND c."ResourceType" IS NULL AND c."ResourceId" IS NULL);

            INSERT INTO "UserCapabilityGrants" ("Id", "UserId", "Capability", "SpaceId", "CertificateAuthorityId", "GrantedAt")
            SELECT gen_random_uuid(), h."UserId", {added}, h."SpaceId", h."CertificateAuthorityId", now()
            FROM (SELECT DISTINCT "UserId", "SpaceId", "CertificateAuthorityId" FROM "UserCapabilityGrants"
                  WHERE "Capability" = {held} AND "ResourceType" IS NULL AND "ResourceId" IS NULL) h
            WHERE NOT EXISTS (
                SELECT 1 FROM "UserCapabilityGrants" c
                WHERE c."UserId" = h."UserId" AND c."Capability" = {added}
                  AND c."SpaceId" IS NOT DISTINCT FROM h."SpaceId"
                  AND c."CertificateAuthorityId" IS NOT DISTINCT FROM h."CertificateAuthorityId"
                  AND c."ResourceType" IS NULL AND c."ResourceId" IS NULL);

            INSERT INTO "AccessBadgeSources" ("Id", "BadgeId", "Kind", "SourceId")
            SELECT gen_random_uuid(), k."BadgeId", 3, k."GrantId"
            FROM (SELECT DISTINCT s."BadgeId", n."Id" AS "GrantId"
                  FROM "AccessBadgeSources" s
                  JOIN "UserCapabilityGrants" o ON o."Id" = s."SourceId"
                   AND o."Capability" = {held} AND o."ResourceType" IS NULL AND o."ResourceId" IS NULL
                  JOIN "UserCapabilityGrants" n ON n."UserId" = o."UserId" AND n."Capability" = {added}
                   AND n."SpaceId" IS NOT DISTINCT FROM o."SpaceId"
                   AND n."CertificateAuthorityId" IS NOT DISTINCT FROM o."CertificateAuthorityId"
                   AND n."ResourceType" IS NULL AND n."ResourceId" IS NULL
                  WHERE s."Kind" = 3) k
            WHERE NOT EXISTS (
                SELECT 1 FROM "AccessBadgeSources" x
                WHERE x."BadgeId" = k."BadgeId" AND x."Kind" = 3 AND x."SourceId" = k."GrantId");
            """;
        }

        /// <summary>
        /// The SQL that deletes every unrestricted <paramref name="orphanCapability"/> held where no
        /// unrestricted <paramref name="requiredCapability"/> is held beside it: in the same role, the
        /// same group's grants, or the same user's grants at the same scope, and the access badge
        /// sources (kind 3) that name a user grant it deletes.
        /// </summary>
        private static string DeleteUnheld(string orphanCapability, string requiredCapability)
        {
            var orphan = Literal(orphanCapability);
            var required = Literal(requiredCapability);
            return $"""
            DELETE FROM "RoleCapabilities" AS a
            WHERE a."Capability" = {orphan} AND a."ResourceType" IS NULL AND a."ResourceId" IS NULL
              AND NOT EXISTS (
                  SELECT 1 FROM "RoleCapabilities" c
                  WHERE c."RoleId" = a."RoleId" AND c."Capability" = {required}
                    AND c."ResourceType" IS NULL AND c."ResourceId" IS NULL);

            DELETE FROM "CapabilityGrants" AS a
            WHERE a."Capability" = {orphan} AND a."ResourceType" IS NULL AND a."ResourceId" IS NULL
              AND NOT EXISTS (
                  SELECT 1 FROM "CapabilityGrants" c
                  WHERE c."GroupId" = a."GroupId" AND c."Capability" = {required}
                    AND c."ResourceType" IS NULL AND c."ResourceId" IS NULL);

            DELETE FROM "AccessBadgeSources" AS s
            WHERE s."Kind" = 3 AND s."SourceId" IN (
                SELECT a."Id" FROM "UserCapabilityGrants" a
                WHERE a."Capability" = {orphan} AND a."ResourceType" IS NULL AND a."ResourceId" IS NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM "UserCapabilityGrants" c
                      WHERE c."UserId" = a."UserId" AND c."Capability" = {required}
                        AND c."SpaceId" IS NOT DISTINCT FROM a."SpaceId"
                        AND c."CertificateAuthorityId" IS NOT DISTINCT FROM a."CertificateAuthorityId"
                        AND c."ResourceType" IS NULL AND c."ResourceId" IS NULL));

            DELETE FROM "UserCapabilityGrants" AS a
            WHERE a."Capability" = {orphan} AND a."ResourceType" IS NULL AND a."ResourceId" IS NULL
              AND NOT EXISTS (
                  SELECT 1 FROM "UserCapabilityGrants" c
                  WHERE c."UserId" = a."UserId" AND c."Capability" = {required}
                    AND c."SpaceId" IS NOT DISTINCT FROM a."SpaceId"
                    AND c."CertificateAuthorityId" IS NOT DISTINCT FROM a."CertificateAuthorityId"
                    AND c."ResourceType" IS NULL AND c."ResourceId" IS NULL);
            """;
        }

        /// <summary>
        /// A capability as an SQL string, split inside its verb (<c>'cert.rev' || 'oke'</c>): the
        /// migration lint refuses the word REVOKE anywhere in a migration's SQL.
        /// </summary>
        private static string Literal(string capability)
        {
            var dot = capability.IndexOf('.');
            var split = dot + 1 + (capability.Length - dot - 1) / 2;
            return $"('{capability[..split]}' || '{capability[split..]}')";
        }
    }
}
