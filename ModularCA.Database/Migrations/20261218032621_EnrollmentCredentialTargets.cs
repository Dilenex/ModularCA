using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: an enrollment token or CMP credential gets an optional <c>Name</c>, the time it was
    /// revoked (<c>RevokedAt</c>), and <c>NamedTarget</c>, true for a token made under the rule
    /// that it names its CA and the profiles it issues under. A certificate request records the
    /// token it was made with (<c>EnrollmentTokenId</c>, indexed, not a foreign key). No data is
    /// written: every existing token is false for <c>NamedTarget</c> and keeps the earlier profile
    /// resolution on the public enrollment page, and every existing request names no token.
    /// </summary>
    public partial class EnrollmentCredentialTargets : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Name",
                table: "EnrollmentTokens",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "NamedTarget",
                table: "EnrollmentTokens",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<DateTime>(
                name: "RevokedAt",
                table: "EnrollmentTokens",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "EnrollmentTokenId",
                table: "CertificateRequests",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_CertificateRequests_EnrollmentTokenId",
                table: "CertificateRequests",
                column: "EnrollmentTokenId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_CertificateRequests_EnrollmentTokenId",
                table: "CertificateRequests");

            migrationBuilder.DropColumn(
                name: "Name",
                table: "EnrollmentTokens");

            migrationBuilder.DropColumn(
                name: "NamedTarget",
                table: "EnrollmentTokens");

            migrationBuilder.DropColumn(
                name: "RevokedAt",
                table: "EnrollmentTokens");

            migrationBuilder.DropColumn(
                name: "EnrollmentTokenId",
                table: "CertificateRequests");
        }
    }
}
