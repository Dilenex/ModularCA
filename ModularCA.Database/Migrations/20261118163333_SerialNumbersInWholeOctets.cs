using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.6: X.509 serial numbers are stored in whole octets, as <c>openssl x509 -serial</c>
    /// prints them (<c>02C06F</c>), where 0.4.5 and earlier stored the minimal form, which drops
    /// the leading zero of a first octet below <c>0x10</c> (<c>2C06F</c>). Changes no table, column
    /// or index: it rewrites the text of every column of the application database that holds an
    /// X.509 serial.
    /// <para>
    /// The columns: <c>Certificates.SerialNumber</c>, <c>Certificates.EncryptionCertSerialNumber</c>,
    /// <c>CertificateRequests.EncryptionCertSerialNumber</c>, <c>RevokedSerialTombstones.SerialNumber</c>,
    /// <c>TrustAnchors.SerialNumber</c> and <c>MtlsCredentials.SerialNumber</c>. SSH certificate
    /// serials are numbers and are not touched. Serials inside JSON (ceremony parameters,
    /// continuity events) are left as they were written; nothing is looked up by them. The audit
    /// database is a separate one and is not rewritten at all: its records say what was written
    /// at the time, and the general audit log is hash-chained over its text.
    /// </para>
    /// <para>
    /// The form written, which is a frozen copy of <c>CertificateUtil.FormatSerialNumber</c> as of
    /// this release: upper-case hex, leading zeros removed, then one zero put back when the
    /// number of digits is odd; <c>00</c> for zero; a minus sign, which only a malformed
    /// certificate from outside has, stays in front. So a row an older build wrote with the DER
    /// zero octet in front (<c>00FF01</c>) becomes <c>FF01</c>, and lower case becomes upper case.
    /// Text that is not hex is left alone.
    /// </para>
    /// <para>
    /// A row already in that form is not written, so the migration can run on a table that is
    /// partly or wholly in the new form and changes nothing the second time. An empty database
    /// is left empty.
    /// </para>
    /// <para>
    /// Three of the columns are under a unique index together with a second column:
    /// <c>Certificates</c> and <c>TrustAnchors</c> with <c>Issuer</c>, and
    /// <c>RevokedSerialTombstones</c> with <c>CaCertificateId</c>. Two rows there that hold one
    /// number in two spellings (<c>7C1</c> and <c>07C1</c>) cannot both be rewritten, and a row
    /// left as it was is one that OCSP, EST, SCEP, MSAE and the mTLS gate do not find: they ask
    /// for the stored form alone, and a miss on those paths reads as "not revoked". So the
    /// migration refuses first (P1 to P3), naming the table and the rows, and writes nothing.
    /// It does not merge the rows itself: that would change or remove a revocation outside the
    /// audit log and the signer's journal. No released build writes a serial in two spellings
    /// (every writer went through <c>FormatSerialNumber</c>, and the columns compare without
    /// regard to case), so the refusal is for a database that was edited by hand or loaded by
    /// another tool. Rows whose second column is null are outside the index and are all rewritten.
    /// </para>
    /// </summary>
    public partial class SerialNumbersInWholeOctets : Migration
    {
        /// <summary>Text this migration reads as a serial: hex digits, with or without a minus sign.</summary>
        private const string Hex = "^-?[0-9A-Fa-f]+$";

        /// <summary>How many groups of rows a refusal lists; the count it gives is of all of them.</summary>
        private const int Listed = 20;

        /// <summary>What every refusal ends with: what was done, and what to do.</summary>
        private const string Remedy =
            " This migration changed nothing. Back up the database, then in each group keep one row and delete the "
            + "others or correct their serial; if any row of a group is revoked, the row kept must be revoked. Then "
            + "start the upgrade again.";

        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            RefuseSerialsRecordedTwice(migrationBuilder);
            Rewrite(migrationBuilder, Whole);
        }

        /// <summary>
        /// The refusals, P1 to P3: one for each serial column a unique index covers. Each fails
        /// while two rows hold one number in different spellings under the same value of the
        /// index's other column, and lists the rows by id with the serial each holds. The same
        /// rows collide whichever form the rewrite goes to, so <c>Down</c> runs these too.
        /// </summary>
        private static void RefuseSerialsRecordedTwice(MigrationBuilder migrationBuilder)
        {
            // P1
            var p1 = RecordedTwice("Certificates", "CertificateId", "SerialNumber", "Issuer");
            migrationBuilder.FailIf(p1.Condition,
                "The Certificates table holds {0} serial number(s) stored more than once under one issuer in different "
                + $"spellings. The rows, by CertificateId with the serial each holds (the first {Listed} groups): {{1}}. From 0.5.0 "
                + "a serial is stored in whole octets, so the rows of a group would hold the same text, which the unique index "
                + "on serial and issuer refuses; and a row left as it is would not be found when OCSP, EST, SCEP, MSAE or an "
                + "mTLS sign-in asks whether the certificate is revoked. No released build writes a serial in two spellings: "
                + "the rows of a group are one certificate recorded twice." + Remedy,
                p1.Count, p1.Listing);

            // P2
            var p2 = RecordedTwice("RevokedSerialTombstones", "Id", "SerialNumber", "CaCertificateId");
            migrationBuilder.FailIf(p2.Condition,
                "The RevokedSerialTombstones table holds {0} revoked serial(s) stored more than once for one CA certificate "
                + $"in different spellings. The rows, by Id with the serial each holds (the first {Listed} groups): {{1}}. From 0.5.0 "
                + "a serial is stored in whole octets, so the rows of a group would hold the same text, which the unique index "
                + "on CA certificate and serial refuses; and a row left as it is would not be found when OCSP asks whether "
                + "the serial is revoked. No released build writes a serial in two spellings: the rows of a group are one "
                + "revocation recorded twice. Keep the row with the later ListedUntil." + Remedy,
                p2.Count, p2.Listing);

            // P3
            var p3 = RecordedTwice("TrustAnchors", "Id", "SerialNumber", "Issuer");
            migrationBuilder.FailIf(p3.Condition,
                "The TrustAnchors table holds {0} serial number(s) stored more than once under one issuer in different "
                + $"spellings. The rows, by Id with the serial each holds (the first {Listed} groups): {{1}}. From 0.5.0 a serial "
                + "is stored in whole octets, so the rows of a group would hold the same text, which the unique index on "
                + "serial and issuer refuses. No released build writes a serial in two spellings: the rows of a group are "
                + "one trust anchor recorded twice." + Remedy,
                p3.Count, p3.Listing);
        }

        /// <summary>
        /// Takes every serial back to the minimal form (no leading zeros; <c>0</c> for zero),
        /// which is the only form 0.4.5 and earlier compare with, under the same rules: it
        /// refuses while a serial is recorded twice, and a row already in that form is not written.
        /// </summary>
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            RefuseSerialsRecordedTwice(migrationBuilder);
            Rewrite(migrationBuilder, Minimal);
        }

        /// <summary>Rewrites every serial column to <paramref name="form"/>, the columns under a unique index first.</summary>
        private static void Rewrite(MigrationBuilder migrationBuilder, System.Func<string, string> form)
        {
            migrationBuilder.Sql(Plain("Certificates", "SerialNumber", form));
            migrationBuilder.Sql(Plain("RevokedSerialTombstones", "SerialNumber", form));
            migrationBuilder.Sql(Plain("TrustAnchors", "SerialNumber", form));
            migrationBuilder.Sql(Plain("Certificates", "EncryptionCertSerialNumber", form));
            migrationBuilder.Sql(Plain("CertificateRequests", "EncryptionCertSerialNumber", form));
            migrationBuilder.Sql(Plain("MtlsCredentials", "SerialNumber", form));
        }

        /// <summary>
        /// The <c>FailIf</c> arguments for a serial column that a unique index covers together
        /// with <paramref name="scope"/>: the condition (two rows of one scope hold the same
        /// number), the number of such groups, and the first <see cref="Listed"/> groups, each as
        /// its rows' ids in order with the serial each holds. Rows are grouped by the number,
        /// which is the same whichever form they are rewritten to. A null scope is left out, as
        /// the index leaves it out: such rows never collide.
        /// </summary>
        private static (string Condition, string Count, string Listing) RecordedTwice(string table, string key, string column, string scope)
        {
            var groups = $"""
                SELECT {Whole($"\"{column}\"::text")} AS serial,
                       string_agg("{key}"::text || ' (' || "{column}"::text || ')', ' and ' ORDER BY "{key}") AS held
                FROM "{table}"
                WHERE "{column}"::text ~ '{Hex}' AND "{scope}" IS NOT NULL
                GROUP BY "{scope}", 1
                HAVING count(*) > 1
                """;
            return (
                $"EXISTS ({groups})",
                $"(SELECT count(*) FROM ({groups}) g)",
                $"(SELECT string_agg(l.held, '; ' ORDER BY l.serial, l.held) FROM (SELECT g.serial, g.held FROM ({groups}) g ORDER BY g.serial, g.held LIMIT {Listed}) l)");
        }

        /// <summary>
        /// The SQL expression for the whole-octet form of the hex text <paramref name="value"/>
        /// (an SQL expression of type text).
        /// </summary>
        private static string Whole(string value)
        {
            var digits = Digits(value);
            return $"""
                (CASE WHEN {value} LIKE '-%' THEN '-' ELSE '' END
                 || CASE WHEN {digits} = '' THEN '00'
                         WHEN length({digits}) % 2 = 1 THEN '0' || {digits}
                         ELSE {digits} END)
                """;
        }

        /// <summary>
        /// The SQL expression for the minimal form of the hex text <paramref name="value"/>
        /// (an SQL expression of type text).
        /// </summary>
        private static string Minimal(string value)
        {
            var digits = Digits(value);
            return $"""
                (CASE WHEN {value} LIKE '-%' THEN '-' ELSE '' END
                 || CASE WHEN {digits} = '' THEN '0' ELSE {digits} END)
                """;
        }

        /// <summary>The digits of <paramref name="value"/> in upper case, without a sign and without leading zeros.</summary>
        private static string Digits(string value) => $"ltrim(upper(ltrim({value}, '-')), '0')";

        /// <summary>
        /// Rewrites a serial column: every row whose text differs from the form wanted. For a
        /// column under a unique index, <see cref="RefuseSerialsRecordedTwice"/> has run first, so
        /// no row's new text is another row's; were one to be, the index would fail the statement
        /// and the migration with it, and nothing would be left half rewritten.
        /// </summary>
        private static string Plain(string table, string column, System.Func<string, string> form) =>
            $"""
            UPDATE "{table}"
            SET "{column}" = {form($"\"{column}\"::text")}
            WHERE "{column}"::text ~ '{Hex}'
              AND "{column}"::text <> {form($"\"{column}\"::text")};
            """;
    }
}
