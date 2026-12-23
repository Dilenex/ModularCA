using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.5 seeded the request profile "Web TLS (Internal)" over "Web TLS Certificate Profile", the
    /// profile 0.5.0 keeps for the console's own certificate. Request profiles, open requests and
    /// certificates people requested under it move to the instance's "TLS Server" profile, so they
    /// can still be requested, reissued and renewed. The system's own rows are left alone, and
    /// nothing changes where the instance has no instance-wide "TLS Server" profile.
    /// </summary>
    public partial class WebTlsRequestsLeaveTheSystemProfile : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(
                """
                DO $$
                DECLARE web uuid; tls uuid;
                BEGIN
                    SELECT "Id" INTO web FROM "CertProfiles" WHERE "Name" = 'Web TLS Certificate Profile' ORDER BY "Id" LIMIT 1;
                    SELECT "Id" INTO tls FROM "CertProfiles"
                        WHERE "Name" = 'TLS Server' AND NOT "IsCaProfile" AND "SpaceId" IS NULL AND "CertificateAuthorityId" IS NULL
                        ORDER BY "Id" LIMIT 1;
                    IF web IS NULL OR tls IS NULL THEN RETURN; END IF;

                    UPDATE "RequestProfiles"
                        SET "AllowedCertProfileIds" = replace("AllowedCertProfileIds", web::text, tls::text)
                        WHERE "AllowedCertProfileIds" LIKE '%' || web::text || '%'
                          AND "AllowedCertProfileIds" NOT LIKE '%' || tls::text || '%';
                    UPDATE "RequestProfiles" SET "DefaultCertProfileId" = tls WHERE "DefaultCertProfileId" = web;

                    UPDATE "Certificates" c SET "CertProfileId" = tls
                        WHERE c."CertProfileId" = web AND NOT c."IsCA"
                          AND EXISTS (SELECT 1 FROM "CertificateRequests" r
                                      WHERE r."IssuedCertificateId" = c."CertificateId" AND NOT r."IsInfrastructureCert")
                          AND NOT EXISTS (SELECT 1 FROM "CertificateRequests" r
                                          WHERE r."IssuedCertificateId" = c."CertificateId" AND r."IsInfrastructureCert");
                    UPDATE "CertificateRequests" SET "CertProfileId" = tls
                        WHERE "CertProfileId" = web AND NOT "IsInfrastructureCert";
                END $$;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
        }
    }
}
