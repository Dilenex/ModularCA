using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.6: adds <c>EntryCount</c> to <c>Keystores</c>, nullable, empty on every existing row.
    /// It records how many entries the keystore file held at its last verified write or load. A
    /// keystore only grows and its main passphrase never changes, so every older copy of a file
    /// (a <c>.bak</c>, a snapshot, an earlier backup) still decrypts and verifies; the signer
    /// refuses a file with fewer entries than the row records, which would silently drop the CA
    /// and SSH keys added since. The version 2 pin MAC covers the count, so it cannot be lowered
    /// without the secondary passphrase.
    /// <para>
    /// The migration writes no value: the count needs the file, and the row's MAC needs the
    /// secondary passphrase, and only the signer holds both. At the first load after the upgrade
    /// the signer records each keystore's count and rewrites its version 1 pin MAC as version 2.
    /// Until then a row without a count is not checked, as before.
    /// </para>
    /// <para>
    /// Down drops the column. A build before 0.4.6 cannot read a version 2 pin MAC either, so
    /// going back means restoring the database taken before the upgrade.
    /// </para>
    /// </summary>
    public partial class KeystoreEntryCount : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "EntryCount",
                table: "Keystores",
                type: "integer",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "EntryCount",
                table: "Keystores");
        }
    }
}
