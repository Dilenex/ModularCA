using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: an ACME external account binding key is kept sealed by the signer
    /// (<c>HmacKeyWrapped</c>) and may be bound to one CA (<c>CertificateAuthorityId</c>, deleted
    /// with its CA). <c>HmacKey</c>, the key in the clear, becomes nullable: the material of every
    /// used key is erased here, since nothing reads it again, and an unused key keeps its key in
    /// the clear, so it goes on working, until the start-time pass (<c>SealedSecretReseal</c>)
    /// seals it with the running signer, which a migration does not have. Every existing key stays
    /// bound to no CA and is accepted where it was. Down deletes the unused keys that have no key
    /// in the clear (every key created or sealed since), which an older build would read as an
    /// empty key and every CA would accept.
    /// </summary>
    public partial class AcmeEabKeySealAndCa : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AlterColumn<string>(
                name: "HmacKey",
                table: "AcmeEabKeys",
                type: "text",
                nullable: true,
                oldClrType: typeof(string),
                oldType: "text");

            migrationBuilder.AddColumn<Guid>(
                name: "CertificateAuthorityId",
                table: "AcmeEabKeys",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "HmacKeyWrapped",
                table: "AcmeEabKeys",
                type: "character varying(1024)",
                maxLength: 1024,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_AcmeEabKeys_CertificateAuthorityId",
                table: "AcmeEabKeys",
                column: "CertificateAuthorityId");

            migrationBuilder.AddForeignKey(
                name: "FK_AcmeEabKeys_CertificateAuthorities_CertificateAuthorityId",
                table: "AcmeEabKeys",
                column: "CertificateAuthorityId",
                principalTable: "CertificateAuthorities",
                principalColumn: "Id",
                onDelete: ReferentialAction.Cascade);

            migrationBuilder.Sql("UPDATE \"AcmeEabKeys\" SET \"HmacKey\" = NULL WHERE \"IsUsed\";");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DELETE FROM \"AcmeEabKeys\" WHERE \"HmacKey\" IS NULL AND NOT \"IsUsed\";");

            migrationBuilder.DropForeignKey(
                name: "FK_AcmeEabKeys_CertificateAuthorities_CertificateAuthorityId",
                table: "AcmeEabKeys");

            migrationBuilder.DropIndex(
                name: "IX_AcmeEabKeys_CertificateAuthorityId",
                table: "AcmeEabKeys");

            migrationBuilder.DropColumn(
                name: "CertificateAuthorityId",
                table: "AcmeEabKeys");

            migrationBuilder.DropColumn(
                name: "HmacKeyWrapped",
                table: "AcmeEabKeys");

            migrationBuilder.Sql("UPDATE \"AcmeEabKeys\" SET \"HmacKey\" = '' WHERE \"HmacKey\" IS NULL;");

            migrationBuilder.AlterColumn<string>(
                name: "HmacKey",
                table: "AcmeEabKeys",
                type: "text",
                nullable: false,
                defaultValue: "",
                oldClrType: typeof(string),
                oldType: "text",
                oldNullable: true);
        }
    }
}
