using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: a protocol default for new CAs can name the request profile a new CA's protocol
    /// holds its requests to. The column starts null on every row: no existing default, and so no
    /// CA created later, is given a request profile by the upgrade, since one would start refusing
    /// or holding requests that are issued today. The key is RESTRICT, so deleting a request
    /// profile a default names is refused rather than quietly leaving new CAs without one.
    /// </summary>
    public partial class ProtocolDefaultRequestProfile : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "RequestProfileId",
                table: "ProtocolDefaults",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_ProtocolDefaults_RequestProfileId",
                table: "ProtocolDefaults",
                column: "RequestProfileId");

            migrationBuilder.AddForeignKey(
                name: "FK_ProtocolDefaults_RequestProfiles_RequestProfileId",
                table: "ProtocolDefaults",
                column: "RequestProfileId",
                principalTable: "RequestProfiles",
                principalColumn: "Id",
                onDelete: ReferentialAction.Restrict);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_ProtocolDefaults_RequestProfiles_RequestProfileId",
                table: "ProtocolDefaults");

            migrationBuilder.DropIndex(
                name: "IX_ProtocolDefaults_RequestProfileId",
                table: "ProtocolDefaults");

            migrationBuilder.DropColumn(
                name: "RequestProfileId",
                table: "ProtocolDefaults");
        }
    }
}
