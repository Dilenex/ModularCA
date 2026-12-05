using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: adds <c>SubjectPublicKeyInfo</c> (bytea) and <c>ProofOfPossession</c> (up to 32
    /// characters) to <c>CertificateRequests</c>, both nullable and empty on every existing row.
    /// A request for an ML-KEM key, which cannot sign a PKCS#10, keeps the key's DER
    /// SubjectPublicKeyInfo there with <c>CSR</c> empty, and says how possession of the key was
    /// established (<c>ServerGenerated</c> for a key the CA generated). Every other row is read as
    /// before: a PKCS#10 in <c>CSR</c>, or the marker that carries a CMP request's key there.
    /// <para>
    /// The migration writes no value and changes no row. Down drops both columns; a request for an
    /// ML-KEM key then has an empty <c>CSR</c> and nothing else, which an earlier build refuses to
    /// issue or reissue ("CSR field is empty"), so going back means rejecting such requests first
    /// or restoring the database taken before the upgrade.
    /// </para>
    /// </summary>
    public partial class RequestSubjectPublicKey : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ProofOfPossession",
                table: "CertificateRequests",
                type: "character varying(32)",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "SubjectPublicKeyInfo",
                table: "CertificateRequests",
                type: "bytea",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "ProofOfPossession",
                table: "CertificateRequests");

            migrationBuilder.DropColumn(
                name: "SubjectPublicKeyInfo",
                table: "CertificateRequests");
        }
    }
}
