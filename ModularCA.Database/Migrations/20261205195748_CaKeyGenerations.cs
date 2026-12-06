using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <inheritdoc />
    public partial class CaKeyGenerations : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Kind",
                table: "CaCertificates",
                type: "character varying(20)",
                maxLength: 20,
                nullable: false,
                defaultValue: "Primary");

            migrationBuilder.CreateTable(
                name: "CaKeyGenerations",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    CertificateAuthorityId = table.Column<Guid>(type: "uuid", nullable: false),
                    Generation = table.Column<int>(type: "integer", nullable: false),
                    KeyId = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    KeyAlgorithm = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    State = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    HeadCertificateId = table.Column<Guid>(type: "uuid", nullable: false),
                    OcspResponderCertificateId = table.Column<Guid>(type: "uuid", nullable: true),
                    TsaCertificateId = table.Column<Guid>(type: "uuid", nullable: true),
                    CmpSigningCertificateId = table.Column<Guid>(type: "uuid", nullable: true),
                    KeyStorageType = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    HsmKeyLabel = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    PendingKeyRef = table.Column<Guid>(type: "uuid", nullable: true),
                    PlanJson = table.Column<string>(type: "text", nullable: true),
                    RekeyCeremonyId = table.Column<Guid>(type: "uuid", nullable: true),
                    RetireCeremonyId = table.Column<Guid>(type: "uuid", nullable: true),
                    StagedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    ActivatedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    SupersededAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    RetiredAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    FinalCrlNumber = table.Column<long>(type: "bigint", nullable: true),
                    FinalCrlNextUpdate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    Actor = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_CaKeyGenerations", x => x.Id);
                    table.CheckConstraint("CK_CaKeyGenerations_State", "\"State\" IN ('Pending', 'Staged', 'Active', 'RevocationOnly', 'Retired', 'Abandoned')");
                    table.ForeignKey(
                        name: "FK_CaKeyGenerations_CertificateAuthorities_CertificateAuthorit~",
                        column: x => x.CertificateAuthorityId,
                        principalTable: "CertificateAuthorities",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_CaKeyGenerations_CertificateAuthorityId_Generation",
                table: "CaKeyGenerations",
                columns: new[] { "CertificateAuthorityId", "Generation" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_CaKeyGenerations_CertificateAuthorityId_KeyId",
                table: "CaKeyGenerations",
                columns: new[] { "CertificateAuthorityId", "KeyId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_CaKeyGenerations_OneActivePerCa",
                table: "CaKeyGenerations",
                column: "CertificateAuthorityId",
                unique: true,
                filter: "\"State\" = 'Active'");

            migrationBuilder.CreateIndex(
                name: "IX_CaKeyGenerations_OneRekeyInFlightPerCa",
                table: "CaKeyGenerations",
                column: "CertificateAuthorityId",
                unique: true,
                filter: "\"State\" IN ('Pending', 'Staged')");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "CaKeyGenerations");

            migrationBuilder.DropColumn(
                name: "Kind",
                table: "CaCertificates");
        }
    }
}
