using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MrSecScan.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class YouTrackSync : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "YouTrackMinSeverity",
                table: "Projects",
                type: "character varying(16)",
                maxLength: 16,
                nullable: false,
                defaultValue: "high");

            migrationBuilder.AddColumn<string>(
                name: "YouTrackProject",
                table: "Projects",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AlterColumn<string>(
                name: "YouTrackIssueId",
                table: "Findings",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "text",
                oldNullable: true);

            migrationBuilder.AddColumn<string>(
                name: "YouTrackLastState",
                table: "Findings",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "YouTrackPushedState",
                table: "Findings",
                type: "character varying(32)",
                maxLength: 32,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_Findings_YouTrackIssueId",
                table: "Findings",
                column: "YouTrackIssueId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_Findings_YouTrackIssueId",
                table: "Findings");

            migrationBuilder.DropColumn(
                name: "YouTrackMinSeverity",
                table: "Projects");

            migrationBuilder.DropColumn(
                name: "YouTrackProject",
                table: "Projects");

            migrationBuilder.DropColumn(
                name: "YouTrackLastState",
                table: "Findings");

            migrationBuilder.DropColumn(
                name: "YouTrackPushedState",
                table: "Findings");

            migrationBuilder.AlterColumn<string>(
                name: "YouTrackIssueId",
                table: "Findings",
                type: "text",
                nullable: true,
                oldClrType: typeof(string),
                oldType: "character varying(64)",
                oldMaxLength: 64,
                oldNullable: true);
        }
    }
}
