using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <inheritdoc />
    public partial class CertificatesRestoredFromJournal : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "JournalRestoreNote",
                table: "Certificates",
                type: "character varying(2000)",
                maxLength: 2000,
                nullable: true);

            migrationBuilder.AddColumn<DateTime>(
                name: "JournalRestoredAt",
                table: "Certificates",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "JournalRestoredSeq",
                table: "Certificates",
                type: "bigint",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "JournalCertificatesThroughHash",
                table: "CertificateAuthorities",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "JournalCertificatesThroughSeq",
                table: "CertificateAuthorities",
                type: "bigint",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "JournalRestoreNote",
                table: "Certificates");

            migrationBuilder.DropColumn(
                name: "JournalRestoredAt",
                table: "Certificates");

            migrationBuilder.DropColumn(
                name: "JournalRestoredSeq",
                table: "Certificates");

            migrationBuilder.DropColumn(
                name: "JournalCertificatesThroughHash",
                table: "CertificateAuthorities");

            migrationBuilder.DropColumn(
                name: "JournalCertificatesThroughSeq",
                table: "CertificateAuthorities");
        }
    }
}
