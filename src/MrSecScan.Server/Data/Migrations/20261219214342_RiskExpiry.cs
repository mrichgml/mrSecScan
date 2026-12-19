using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MrSecScan.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class RiskExpiry : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateOnly>(
                name: "RiskExpiryWarnedFor",
                table: "Findings",
                type: "date",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "YouTrackPendingCommand",
                table: "Findings",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "YouTrackPendingComment",
                table: "Findings",
                type: "character varying(4000)",
                maxLength: 4000,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "RiskExpiryWarnedFor",
                table: "Findings");

            migrationBuilder.DropColumn(
                name: "YouTrackPendingCommand",
                table: "Findings");

            migrationBuilder.DropColumn(
                name: "YouTrackPendingComment",
                table: "Findings");
        }
    }
}
