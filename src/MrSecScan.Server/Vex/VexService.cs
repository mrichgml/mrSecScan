using System.Reflection;
using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Data;
using MrSecScan.Server.Ingestion;

namespace MrSecScan.Server.Vex;

/// <summary>Loads a project's dependency-vulnerability findings and their triage times for the VEX writers.</summary>
public sealed class VexService(AppDbContext db, TimeProvider clock)
{
    internal static readonly string Version =
        typeof(VexService).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? typeof(VexService).Assembly.GetName().Version?.ToString() ?? "0.0.0";

    public async Task<VexInput?> LoadAsync(Guid projectId, CancellationToken cancellationToken)
    {
        var project = await db.Projects.FindAsync([projectId], cancellationToken).ConfigureAwait(false);
        if (project is null)
        {
            return null;
        }

        var scan = await DefaultBranchScans.LatestAsync(db, project, requireSbom: false, cancellationToken).ConfigureAwait(false);
        var commit = scan?.Commit;
        var findings = await db.Findings.Where(f => f.ProjectId == projectId && f.Kind == "dependency_vuln" && f.Purl != null)
            .OrderBy(f => f.RuleId).ThenBy(f => f.Purl).ToListAsync(cancellationToken).ConfigureAwait(false);
        var ids = findings.Select(f => f.Id).ToList();
        var lastUpdated = await db.TriageEvents.Where(t => ids.Contains(t.FindingId))
            .GroupBy(t => t.FindingId).Select(g => new { g.Key, At = g.Max(t => t.At) })
            .ToDictionaryAsync(x => x.Key, x => x.At, cancellationToken).ConfigureAwait(false);
        return new VexInput(project, string.IsNullOrWhiteSpace(commit) ? null : commit, findings, lastUpdated, clock.GetUtcNow(), Version);
    }
}
