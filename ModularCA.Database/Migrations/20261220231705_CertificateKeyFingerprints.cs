using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.5.0: the fingerprint of each certificate's key, so a key revoked as compromised is found
    /// among every certificate of the instance with one indexed lookup, and the certificate whose
    /// revocation raised a review flag.
    /// <para>
    /// <c>Certificates.SubjectPublicKeySha256</c> (bytea, 32 bytes, nullable, indexed) holds
    /// <c>KeyFingerprint.Of</c> of the certificate's key. <c>CertificateKeyComponents</c> holds the
    /// fingerprints of the two components of a composite key, one row each (none for any other
    /// key), indexed by fingerprint and removed with the certificate.
    /// <c>CertComplianceFindings.SourceCertificateId</c> (uuid, nullable, indexed) names the
    /// revoked certificate behind a finding a revocation raised.
    /// </para>
    /// <para>
    /// Every new column is NULL and nothing is backfilled here: the fingerprint needs the
    /// certificate parsed, which SQL cannot do. Adding a nullable column with no default changes
    /// only the catalog. The three indexes are built in the migration's transaction, as every
    /// earlier migration builds its indexes; building the one on <c>Certificates</c> reads the
    /// table once and blocks writes to it (not reads) while it does, and with every value NULL it
    /// sorts nothing. Each start then fills the column in the background
    /// (<c>KeyFingerprintBackfill</c>); until a row is filled, the compromised-key check parses it.
    /// </para>
    /// <para>
    /// Down drops the table, the indexes and the columns; nothing else depends on them.
    /// </para>
    /// </summary>
    public partial class CertificateKeyFingerprints : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<byte[]>(
                name: "SubjectPublicKeySha256",
                table: "Certificates",
                type: "bytea",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "SourceCertificateId",
                table: "CertComplianceFindings",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "CertificateKeyComponents",
                columns: table => new
                {
                    CertificateId = table.Column<Guid>(type: "uuid", nullable: false),
                    KeySha256 = table.Column<byte[]>(type: "bytea", maxLength: 32, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_CertificateKeyComponents", x => new { x.CertificateId, x.KeySha256 });
                    table.ForeignKey(
                        name: "FK_CertificateKeyComponents_Certificates_CertificateId",
                        column: x => x.CertificateId,
                        principalTable: "Certificates",
                        principalColumn: "CertificateId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_Certificates_SubjectPublicKeySha256",
                table: "Certificates",
                column: "SubjectPublicKeySha256");

            migrationBuilder.CreateIndex(
                name: "IX_CertComplianceFindings_SourceCertificateId",
                table: "CertComplianceFindings",
                column: "SourceCertificateId");

            migrationBuilder.CreateIndex(
                name: "IX_CertificateKeyComponents_KeySha256",
                table: "CertificateKeyComponents",
                column: "KeySha256");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "CertificateKeyComponents");

            migrationBuilder.DropIndex(
                name: "IX_Certificates_SubjectPublicKeySha256",
                table: "Certificates");

            migrationBuilder.DropIndex(
                name: "IX_CertComplianceFindings_SourceCertificateId",
                table: "CertComplianceFindings");

            migrationBuilder.DropColumn(
                name: "SubjectPublicKeySha256",
                table: "Certificates");

            migrationBuilder.DropColumn(
                name: "SourceCertificateId",
                table: "CertComplianceFindings");
        }
    }
}
