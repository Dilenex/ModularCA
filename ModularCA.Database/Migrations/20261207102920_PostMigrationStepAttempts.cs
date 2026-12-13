using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: <c>PostMigrationSteps</c> records failed attempts as well as completion. A row
    /// without <c>CompletedAt</c> is a step that was tried and did not complete, with how many
    /// times it was run, when last, and why it failed: a start then leaves it to
    /// <c>--run-maintenance</c> instead of trying it again. Rows already present are completed
    /// steps and stay so.
    /// </summary>
    public partial class PostMigrationStepAttempts : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AlterColumn<DateTime>(
                name: "CompletedAt",
                table: "PostMigrationSteps",
                type: "timestamp with time zone",
                nullable: true,
                oldClrType: typeof(DateTime),
                oldType: "timestamp with time zone");

            migrationBuilder.AddColumn<int>(
                name: "Attempts",
                table: "PostMigrationSteps",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<DateTime>(
                name: "LastAttemptAt",
                table: "PostMigrationSteps",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LastFailure",
                table: "PostMigrationSteps",
                type: "character varying(1000)",
                maxLength: 1000,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DELETE FROM \"PostMigrationSteps\" WHERE \"CompletedAt\" IS NULL;");

            migrationBuilder.DropColumn(
                name: "Attempts",
                table: "PostMigrationSteps");

            migrationBuilder.DropColumn(
                name: "LastAttemptAt",
                table: "PostMigrationSteps");

            migrationBuilder.DropColumn(
                name: "LastFailure",
                table: "PostMigrationSteps");

            migrationBuilder.AlterColumn<DateTime>(
                name: "CompletedAt",
                table: "PostMigrationSteps",
                type: "timestamp with time zone",
                nullable: false,
                oldClrType: typeof(DateTime),
                oldType: "timestamp with time zone",
                oldNullable: true);
        }
    }
}
