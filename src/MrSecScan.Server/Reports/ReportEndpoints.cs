using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Auth;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Reports;

public static class ReportEndpoints
{
    /// <summary>API (key) and staff (sign-in) routes for metrics, NOTICE and the evidence pack.</summary>
    public static void MapComplianceReports(this IEndpointRouteBuilder app)
    {
        foreach (var (prefix, policy) in new[] { ("/api/projects", Policies.Api), ("/staff/projects", Policies.StaffViewer) })
        {
            var group = app.MapGroup(prefix).RequireAuthorization(policy);

            group.MapGet("/{id:guid}/metrics", async (Guid id, int? days, MetricsService metrics, CancellationToken ct) =>
                await metrics.ComputeAsync(id, days ?? 90, ct).ConfigureAwait(false) is { } m ? Results.Ok(m) : Results.NotFound());

            group.MapGet("/{id:guid}/notice", async (Guid id, AppDbContext db, TimeProvider clock, CancellationToken ct) =>
            {
                var project = await db.Projects.FindAsync([id], ct).ConfigureAwait(false);
                if (project is null)
                {
                    return Results.NotFound();
                }

                var sbom = await db.Scans.Where(s => s.ProjectId == id && s.Branch == project.DefaultBranch && s.Sbom != null)
                    .OrderByDescending(s => s.UploadedAt).Select(s => s.Sbom).FirstOrDefaultAsync(ct).ConfigureAwait(false);
                return sbom is null
                    ? Results.Problem(statusCode: StatusCodes.Status404NotFound, title: "No SBOM uploaded for the default branch yet.")
                    : Results.Text(NoticeWriter.Write(project.Name, sbom, clock.GetUtcNow()), "text/plain; charset=utf-8");
            });

            group.MapGet("/{id:guid}/evidence-pack", async (Guid id, EvidencePackService packs, CancellationToken ct) =>
                await packs.BuildAsync(id, ct).ConfigureAwait(false) is { } pack
                    ? Results.File(pack.Content, "application/zip", pack.FileName)
                    : Results.NotFound());
        }
    }
}
