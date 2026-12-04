using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ModularCA.Database.Migrations
{
    /// <summary>
    /// 0.4.7: the bulk reissue of a CA's certificates. <c>BulkReissueRuns</c> holds one row for
    /// each plan and, once started, its run; <c>BulkReissueItems</c> one short row for each
    /// certificate of a plan. Both start empty and no existing row of any table is changed. A
    /// unique index over the runs under way lets one run at a time for a source CA.
    /// <para>
    /// Going back drops both tables, and with them every plan and every report.
    /// </para>
    /// </summary>
    public partial class BulkReissue : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "BulkReissueRuns",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    SourceCaId = table.Column<Guid>(type: "uuid", nullable: false),
                    TargetCaId = table.Column<Guid>(type: "uuid", nullable: false),
                    TargetSigningProfileId = table.Column<Guid>(type: "uuid", nullable: true),
                    SpaceId = table.Column<Guid>(type: "uuid", nullable: true),
                    ParametersJson = table.Column<string>(type: "text", nullable: false),
                    RevokeSuperseded = table.Column<bool>(type: "boolean", nullable: false),
                    NotifyHolders = table.Column<bool>(type: "boolean", nullable: false),
                    CertificatesPerMinute = table.Column<int>(type: "integer", nullable: false),
                    State = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    Selected = table.Column<int>(type: "integer", nullable: false),
                    WouldReissue = table.Column<int>(type: "integer", nullable: false),
                    PlanRefused = table.Column<int>(type: "integer", nullable: false),
                    LeftToClient = table.Column<int>(type: "integer", nullable: false),
                    Reissued = table.Column<int>(type: "integer", nullable: false),
                    RunRefused = table.Column<int>(type: "integer", nullable: false),
                    Skipped = table.Column<int>(type: "integer", nullable: false),
                    Failed = table.Column<int>(type: "integer", nullable: false),
                    PlanTotalsJson = table.Column<string>(type: "text", nullable: true),
                    RunTotalsJson = table.Column<string>(type: "text", nullable: true),
                    PlanCursor = table.Column<Guid>(type: "uuid", nullable: true),
                    CreatedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    CreatedByUserId = table.Column<Guid>(type: "uuid", nullable: true),
                    CreatedBy = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    PlannedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    StartedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    StartedByUserId = table.Column<Guid>(type: "uuid", nullable: true),
                    StartedBy = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    CancelRequestedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CancelRequestedBy = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    HeartbeatAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CrlPendingSince = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    FinishedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    Error = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_BulkReissueRuns", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "BulkReissueItems",
                columns: table => new
                {
                    RunId = table.Column<Guid>(type: "uuid", nullable: false),
                    CertificateId = table.Column<Guid>(type: "uuid", nullable: false),
                    CertProfileId = table.Column<Guid>(type: "uuid", nullable: true),
                    Plan = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    PlanReason = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Outcome = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: true),
                    Reason = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Detail = table.Column<string>(type: "character varying(400)", maxLength: 400, nullable: true),
                    NewCertificateId = table.Column<Guid>(type: "uuid", nullable: true),
                    ProcessedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_BulkReissueItems", x => new { x.RunId, x.CertificateId });
                    table.ForeignKey(
                        name: "FK_BulkReissueItems_BulkReissueRuns_RunId",
                        column: x => x.RunId,
                        principalTable: "BulkReissueRuns",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_BulkReissueItems_Pending",
                table: "BulkReissueItems",
                columns: new[] { "RunId", "CertificateId" },
                filter: "\"Plan\" = 'WouldReissue' AND \"Outcome\" IS NULL");

            migrationBuilder.CreateIndex(
                name: "IX_BulkReissueRuns_OneActivePerSourceCa",
                table: "BulkReissueRuns",
                column: "SourceCaId",
                unique: true,
                filter: "\"State\" IN ('Running', 'Canceling')");

            migrationBuilder.CreateIndex(
                name: "IX_BulkReissueRuns_SourceCaId_CreatedAt",
                table: "BulkReissueRuns",
                columns: new[] { "SourceCaId", "CreatedAt" });

            migrationBuilder.CreateIndex(
                name: "IX_BulkReissueRuns_Work",
                table: "BulkReissueRuns",
                column: "CreatedAt",
                filter: "\"State\" IN ('Planning', 'Running', 'Canceling')");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "BulkReissueItems");

            migrationBuilder.DropTable(
                name: "BulkReissueRuns");
        }
    }
}
