using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace MrSecScan.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class RegulatoryCases : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "RegulatoryCases",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Kind = table.Column<string>(type: "character varying(40)", maxLength: 40, nullable: false),
                    Regime = table.Column<string>(type: "character varying(10)", maxLength: 10, nullable: false),
                    Title = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    ProductName = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    ProductVersions = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    AwareAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    OpenedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: true),
                    VulnerabilityReportId = table.Column<Guid>(type: "uuid", nullable: true),
                    CveId = table.Column<string>(type: "character varying(40)", maxLength: 40, nullable: true),
                    EuvdId = table.Column<string>(type: "character varying(40)", maxLength: 40, nullable: true),
                    Details = table.Column<string>(type: "character varying(8000)", maxLength: 8000, nullable: true),
                    SeverityAndImpact = table.Column<string>(type: "character varying(8000)", maxLength: 8000, nullable: true),
                    MaliciousActor = table.Column<string>(type: "character varying(8000)", maxLength: 8000, nullable: true),
                    NatureOfExploit = table.Column<string>(type: "character varying(8000)", maxLength: 8000, nullable: true),
                    RootCause = table.Column<string>(type: "character varying(8000)", maxLength: 8000, nullable: true),
                    Mitigations = table.Column<string>(type: "character varying(8000)", maxLength: 8000, nullable: true),
                    CorrectiveMeasure = table.Column<string>(type: "character varying(8000)", maxLength: 8000, nullable: true),
                    CorrectiveMeasureAvailableAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    MemberStates = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    EarlyWarningSubmittedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    NotificationSubmittedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    FinalReportSubmittedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    UsersInformedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    AuthorityReference = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    ClosedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    CloseReason = table.Column<string>(type: "character varying(8000)", maxLength: 8000, nullable: true),
                    SentAlerts = table.Column<List<string>>(type: "text[]", nullable: false, defaultValueSql: "'{}'::text[]")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_RegulatoryCases", x => x.Id);
                    table.ForeignKey(
                        name: "FK_RegulatoryCases_Projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "Projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                    table.ForeignKey(
                        name: "FK_RegulatoryCases_VulnerabilityReports_VulnerabilityReportId",
                        column: x => x.VulnerabilityReportId,
                        principalTable: "VulnerabilityReports",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateTable(
                name: "RegulatoryCaseEvents",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    CaseId = table.Column<Guid>(type: "uuid", nullable: false),
                    Action = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    Stage = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: true),
                    Actor = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    Note = table.Column<string>(type: "character varying(8000)", maxLength: 8000, nullable: true),
                    At = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_RegulatoryCaseEvents", x => x.Id);
                    table.ForeignKey(
                        name: "FK_RegulatoryCaseEvents_RegulatoryCases_CaseId",
                        column: x => x.CaseId,
                        principalTable: "RegulatoryCases",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_RegulatoryCaseEvents_CaseId_At",
                table: "RegulatoryCaseEvents",
                columns: new[] { "CaseId", "At" });

            migrationBuilder.CreateIndex(
                name: "IX_RegulatoryCases_ClosedAt_AwareAt",
                table: "RegulatoryCases",
                columns: new[] { "ClosedAt", "AwareAt" });

            migrationBuilder.CreateIndex(
                name: "IX_RegulatoryCases_ProjectId",
                table: "RegulatoryCases",
                column: "ProjectId");

            migrationBuilder.CreateIndex(
                name: "IX_RegulatoryCases_VulnerabilityReportId",
                table: "RegulatoryCases",
                column: "VulnerabilityReportId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "RegulatoryCaseEvents");

            migrationBuilder.DropTable(
                name: "RegulatoryCases");
        }
    }
}
