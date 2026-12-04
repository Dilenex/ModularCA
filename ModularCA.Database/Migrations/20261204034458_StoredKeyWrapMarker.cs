using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: adds <c>PrivateKeyWrap</c> to <c>Certificates</c> and <c>CertificateRequests</c>,
    /// nullable, empty on every existing row, and a partial index on each table over the rows
    /// that hold a stored key with no marker. The column says how the AES key in
    /// <c>EncryptedAesForPrivateKey</c> is wrapped. Until now that followed from the type of the
    /// wrapping CA key (RSA-OAEP under RSA, a passphrase-derived wrap otherwise); once an RSA
    /// CA's rows are moved to the passphrase-derived wrap it no longer does, so the row says it.
    /// <para>
    /// The migration writes no value and changes no key. Which wrap an unmarked row holds
    /// depends on its CA's key, and moving one needs the CA private key and the keystore's
    /// secondary passphrase, which only the signer holds: the control role asks the signer for
    /// each unmarked row at every start (<c>StoredKeyRewrap</c>), and the signer writes the new
    /// wrap and the marker together. An unmarked row is read as before. The indexes are what
    /// make that question cost nothing on an install with no such row, which is nearly all.
    /// </para>
    /// <para>
    /// Down drops the indexes and the column. A row the signer has moved off RSA-OAEP then has
    /// no marker and a wrap an earlier build reads as RSA-OAEP, which fails: going back means
    /// restoring the database taken before the upgrade.
    /// </para>
    /// </summary>
    public partial class StoredKeyWrapMarker : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "PrivateKeyWrap",
                table: "Certificates",
                type: "character varying(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "PrivateKeyWrap",
                table: "CertificateRequests",
                type: "character varying(16)",
                maxLength: 16,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_Certificates_StoredKeyAwaitingRewrap",
                table: "Certificates",
                column: "CertificateId",
                filter: "\"EncryptedAesForPrivateKey\" IS NOT NULL AND \"PrivateKeyWrap\" IS NULL");

            migrationBuilder.CreateIndex(
                name: "IX_CertificateRequests_StoredKeyAwaitingRewrap",
                table: "CertificateRequests",
                column: "Id",
                filter: "\"EncryptedAesForPrivateKey\" IS NOT NULL AND \"PrivateKeyWrap\" IS NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_Certificates_StoredKeyAwaitingRewrap",
                table: "Certificates");

            migrationBuilder.DropIndex(
                name: "IX_CertificateRequests_StoredKeyAwaitingRewrap",
                table: "CertificateRequests");

            migrationBuilder.DropColumn(
                name: "PrivateKeyWrap",
                table: "Certificates");

            migrationBuilder.DropColumn(
                name: "PrivateKeyWrap",
                table: "CertificateRequests");
        }
    }
}
