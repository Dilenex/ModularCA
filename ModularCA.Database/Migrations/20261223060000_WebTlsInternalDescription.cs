using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// "Web TLS (Internal)" no longer issues the console's own certificate, so the description
    /// 0.4.5 seeded for it is replaced where nobody edited it.
    /// </summary>
    public partial class WebTlsInternalDescription : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(
                """
                UPDATE "RequestProfiles"
                    SET "Description" = 'Website certificates requested by hand for internal hosts. Permits organization fields because the issuing CA is the operator''s own, not a public CA.'
                    WHERE "Name" = 'Web TLS (Internal)'
                      AND "Description" = 'Management UI Web TLS certificate (bootstrap + admin reissue). Permits organization fields because the issuing CA is the operator''s own root, not a public DV CA.';
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
        }
    }
}
