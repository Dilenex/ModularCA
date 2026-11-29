using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.6: removes the second copy of a CA private key that bootstrap wrote to the
    /// <c>Certificates</c> row of the Root CA and the System Signing CA (AES-256-CBC content,
    /// with the AES key wrapped under the CA's own RSA key or, for any other algorithm, under a
    /// key derived from the <c>ca-certs</c> secondary passphrase). The keystore holds the key;
    /// no build reads the copy. Changes no table, column or index: on every row with
    /// <c>IsCA</c> set it nulls <c>EncryptedPrivateKey</c>, <c>AesKeyEncryptionIv</c> and
    /// <c>EncryptedAesForPrivateKey</c>.
    /// <para>
    /// No CA row's stored key could be exported, so nothing that worked stops working: the
    /// signer exports only an end-entity key, and classifies a CA row as a CA key or, with no
    /// <c>CertificateAuthorities</c> row naming it, as a key of unknown kind. The Export PFX
    /// offer for these rows, which the signer always refused, goes away. End-entity rows are not
    /// touched. A row already clear is not written, so a second run changes nothing.
    /// </para>
    /// <para>
    /// Down writes nothing: the copy cannot be put back, and nothing needs it. Rows that a
    /// <c>VACUUM</c> has not yet reclaimed, the WAL, replicas and backups taken before this
    /// migration still hold the copy.
    /// </para>
    /// </summary>
    public partial class RemoveBootstrapCaKeyCopies : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(
                "UPDATE \"Certificates\" SET \"EncryptedPrivateKey\" = NULL, \"AesKeyEncryptionIv\" = NULL, \"EncryptedAesForPrivateKey\" = NULL "
                + "WHERE \"IsCA\" AND (\"EncryptedPrivateKey\" IS NOT NULL OR \"AesKeyEncryptionIv\" IS NOT NULL OR \"EncryptedAesForPrivateKey\" IS NOT NULL);");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
        }
    }
}
