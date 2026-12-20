using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Ingestion;

/// <summary>Finds the latest scan of a project's default branch, including Perforce depot paths.</summary>
public static class DefaultBranchScans
{
    /// <summary>Latest scan whose branch matches the project's default branch, or null.</summary>
    public static async Task<Scan?> LatestAsync(AppDbContext db, Project project, bool requireSbom, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(project);
        var query = db.Scans.AsNoTracking().Where(s => s.ProjectId == project.Id);
        if (requireSbom)
        {
            query = query.Where(s => s.Sbom != null);
        }

        var scans = await query.OrderByDescending(s => s.UploadedAt).ToListAsync(cancellationToken).ConfigureAwait(false);
        return scans.FirstOrDefault(s => BranchNames.Same(s.Branch, project.DefaultBranch));
    }
}
