using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.5.0: the certificate a request replaces when it is issued.
    /// <para>
    /// <c>CertificateRequests.SupersedesCertificateId</c> (uuid, nullable, indexed, not a foreign
    /// key) is set on a console reissue under new names that waits for an approver: issuing that
    /// request marks the named certificate reissued and, unless the operator unticks it, revokes it
    /// as superseded. <c>RenewalOfCertificateId</c> stays the lineage link of every renewal and
    /// reissue; only this column asks for the revocation.
    /// </para>
    /// <para>
    /// The column is NULL for every existing request and nothing is backfilled; NULL revokes
    /// nothing. Adding a nullable column with no default changes only the catalog.
    /// </para>
    /// <para>
    /// <c>Certificates.KeptValidAfterReissue</c> (boolean, not null, default false) records, in
    /// the transaction that marks a certificate reissued, that the operator kept it valid. Only
    /// such a certificate may be renewed after its reissue; one whose revocation as superseded is
    /// still to run, or failed, may not. A constant default on PostgreSQL 11 and later changes
    /// only the catalog.
    /// </para>
    /// <para>
    /// Before this release issuance did not look at the reissued flag, so a certificate reissued
    /// and left unrevoked (a bulk reissue that kept its predecessors, a revocation that failed)
    /// could still be renewed. Up keeps that: every row marked reissued and not revoked is set
    /// true, in one UPDATE. Every other existing row, and every row a journal restore writes
    /// later, reads false, which is not renewable once reissued.
    /// </para>
    /// <para>
    /// Down drops the index and both columns; nothing else depends on them.
    /// </para>
    /// </summary>
    public partial class RequestSupersedesCertificate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "SupersedesCertificateId",
                table: "CertificateRequests",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_CertificateRequests_SupersedesCertificateId",
                table: "CertificateRequests",
                column: "SupersedesCertificateId");

            migrationBuilder.AddColumn<bool>(
                name: "KeptValidAfterReissue",
                table: "Certificates",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.Sql(
                """UPDATE "Certificates" SET "KeptValidAfterReissue" = true WHERE "IsReissued" AND NOT "Revoked";""");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "KeptValidAfterReissue",
                table: "Certificates");

            migrationBuilder.DropIndex(
                name: "IX_CertificateRequests_SupersedesCertificateId",
                table: "CertificateRequests");

            migrationBuilder.DropColumn(
                name: "SupersedesCertificateId",
                table: "CertificateRequests");
        }
    }
}
