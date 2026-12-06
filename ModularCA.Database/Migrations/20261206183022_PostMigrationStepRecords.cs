using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: adds <c>PostMigrationSteps</c>, which records the once-only maintenance the control
    /// role runs after a migration, outside a transaction (<c>ModularCA.Database.PostMigrationSteps</c>).
    /// A database with no certificate has nothing for the first such step to rewrite, so it is
    /// recorded as done here: a new install never runs it.
    /// </summary>
    public partial class PostMigrationStepRecords : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "PostMigrationSteps",
                columns: table => new
                {
                    Name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    CompletedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_PostMigrationSteps", x => x.Name);
                });

            migrationBuilder.Sql(
                "INSERT INTO \"PostMigrationSteps\" (\"Name\", \"CompletedAt\") "
                + "SELECT 'CompactCertificatesAfterCaKeyCopyRemoval', now() WHERE NOT EXISTS (SELECT 1 FROM \"Certificates\");");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "PostMigrationSteps");
        }
    }
}
