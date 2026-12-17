using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: a compliance finding can be accepted instead of resolved. Five nullable columns on
    /// <c>CertComplianceFindings</c> record who accepted it (<c>AcceptedByUserId</c>, and
    /// <c>AcceptedByUsername</c> as it was then), when (<c>AcceptedAt</c>), why
    /// (<c>AcceptReason</c>, up to 500 characters) and until when (<c>AcceptedUntil</c>, null for
    /// no end). An accepted finding stays unresolved, so the compliance scan keeps judging it but
    /// neither raises it again nor alerts for it. Existing rows keep every value: a finding
    /// resolved before is closed history, an open one stays open. The audit database's copy of
    /// the table is not used and does not get these columns. Schema only; no rows change.
    /// </summary>
    public partial class ComplianceFindingAcceptance : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "AcceptReason",
                table: "CertComplianceFindings",
                type: "character varying(500)",
                maxLength: 500,
                nullable: true);

            migrationBuilder.AddColumn<DateTime>(
                name: "AcceptedAt",
                table: "CertComplianceFindings",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "AcceptedByUserId",
                table: "CertComplianceFindings",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "AcceptedByUsername",
                table: "CertComplianceFindings",
                type: "character varying(255)",
                maxLength: 255,
                nullable: true);

            migrationBuilder.AddColumn<DateTime>(
                name: "AcceptedUntil",
                table: "CertComplianceFindings",
                type: "timestamp with time zone",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "AcceptReason",
                table: "CertComplianceFindings");

            migrationBuilder.DropColumn(
                name: "AcceptedAt",
                table: "CertComplianceFindings");

            migrationBuilder.DropColumn(
                name: "AcceptedByUserId",
                table: "CertComplianceFindings");

            migrationBuilder.DropColumn(
                name: "AcceptedByUsername",
                table: "CertComplianceFindings");

            migrationBuilder.DropColumn(
                name: "AcceptedUntil",
                table: "CertComplianceFindings");
        }
    }
}
