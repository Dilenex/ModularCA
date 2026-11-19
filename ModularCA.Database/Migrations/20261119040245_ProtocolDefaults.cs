using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.6: what each protocol starts with on a CA created from now on. One row for a protocol
    /// with no space is the instance's default; one with a space is that space's and replaces it
    /// there. The table starts empty, which leaves every new CA on the built-in rule; no existing
    /// row of any table is changed.
    /// </summary>
    public partial class ProtocolDefaults : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ProtocolDefaults",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    SpaceId = table.Column<Guid>(type: "uuid", nullable: true),
                    Protocol = table.Column<string>(type: "citext", maxLength: 16, nullable: false),
                    IsEnabled = table.Column<bool>(type: "boolean", nullable: false),
                    CertProfileId = table.Column<Guid>(type: "uuid", nullable: true),
                    UpdatedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ProtocolDefaults", x => x.Id);
                    table.CheckConstraint("CK_ProtocolDefaults_Protocol_Length", "length(\"Protocol\") <= 16");
                    table.ForeignKey(
                        name: "FK_ProtocolDefaults_CertProfiles_CertProfileId",
                        column: x => x.CertProfileId,
                        principalTable: "CertProfiles",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                    table.ForeignKey(
                        name: "FK_ProtocolDefaults_Spaces_SpaceId",
                        column: x => x.SpaceId,
                        principalTable: "Spaces",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_ProtocolDefaults_CertProfileId",
                table: "ProtocolDefaults",
                column: "CertProfileId");

            migrationBuilder.CreateIndex(
                name: "IX_ProtocolDefaults_Protocol_Instance",
                table: "ProtocolDefaults",
                column: "Protocol",
                unique: true,
                filter: "\"SpaceId\" IS NULL");

            migrationBuilder.CreateIndex(
                name: "IX_ProtocolDefaults_SpaceId_Protocol",
                table: "ProtocolDefaults",
                columns: new[] { "SpaceId", "Protocol" },
                unique: true,
                filter: "\"SpaceId\" IS NOT NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ProtocolDefaults");
        }
    }
}
