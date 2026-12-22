using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.5.0: when every session of an account was last ended, so a refresh token whose session
    /// began before then is refused.
    /// <para>
    /// <c>Users.SessionsNotValidBefore</c> (timestamp with time zone, nullable) is set with the
    /// rotated security stamp each time every session of the account is ended. <c>/auth/refresh</c>
    /// refuses a token whose session (its family's sign-in time) began before it and revokes the
    /// family: a rotation that commits while the sessions are being ended inserts a successor the
    /// revocation cannot see, and this is what stops it.
    /// </para>
    /// <para>
    /// The column is NULL for every existing account and nothing is backfilled; NULL refuses
    /// nothing. Adding a nullable column with no default changes only the catalog. Down drops the
    /// column; nothing else depends on it.
    /// </para>
    /// </summary>
    public partial class SessionsNotValidBefore : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTime>(
                name: "SessionsNotValidBefore",
                table: "Users",
                type: "timestamp with time zone",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "SessionsNotValidBefore",
                table: "Users");
        }
    }
}
