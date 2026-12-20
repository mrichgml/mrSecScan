using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MrSecScan.Server.Data.Migrations
{
    /// <inheritdoc />
    public partial class FindingChangelists : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "FixedCommit",
                table: "Findings",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "IntroducedCommit",
                table: "Findings",
                type: "text",
                nullable: true);

            // Existing findings: the commit of the earliest scan that reported them, and the commit of the
            // scan that last marked a finding fixed, but only while the finding is still fixed.
            migrationBuilder.Sql(
                """
                UPDATE "Findings" AS f
                SET "IntroducedCommit" = s."Commit"
                FROM "Occurrences" AS o
                INNER JOIN "Scans" AS s ON s."Id" = o."ScanId"
                WHERE o."FindingId" = f."Id"
                  AND o."Id" = (
                    SELECT o2."Id"
                    FROM "Occurrences" AS o2
                    INNER JOIN "Scans" AS s2 ON s2."Id" = o2."ScanId"
                    WHERE o2."FindingId" = f."Id"
                    ORDER BY s2."UploadedAt", o2."Id"
                    LIMIT 1
                  );
                """);

            migrationBuilder.Sql(
                """
                UPDATE "Findings" AS f
                SET "FixedCommit" = s."Commit"
                FROM "TriageEvents" AS t
                INNER JOIN "Scans" AS s ON t."Reason" LIKE ('%scan ' || s."Id"::text || '%')
                WHERE f."State" = 'fixed'
                  AND t."FindingId" = f."Id"
                  AND t."ToState" = 'fixed'
                  AND t."Id" = (
                    SELECT MAX(t2."Id")
                    FROM "TriageEvents" AS t2
                    WHERE t2."FindingId" = f."Id" AND t2."ToState" = 'fixed'
                  );
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "FixedCommit",
                table: "Findings");

            migrationBuilder.DropColumn(
                name: "IntroducedCommit",
                table: "Findings");
        }
    }
}
