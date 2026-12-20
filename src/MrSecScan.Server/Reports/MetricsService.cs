using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Reports;

/// <summary>Settings for reports. Section <c>MrSecScan:Reports</c>.</summary>
public sealed class ReportOptions
{
    public const string Section = "MrSecScan:Reports";

    /// <summary>
    /// Target days to fix, per severity. Findings open longer are counted as over target. The CRA asks for
    /// vulnerabilities to be handled "without delay" and does not set numbers; these defaults are a common baseline.
    /// </summary>
    public Dictionary<string, int> FixTargetDays { get; } = new(StringComparer.Ordinal)
    {
        ["critical"] = 7,
        ["high"] = 30,
        ["medium"] = 90,
        ["low"] = 180,
    };
}

/// <param name="Count">Findings fixed in the window.</param>
/// <param name="WithinTarget">Of those, fixed within the target days.</param>
public sealed record TimeToFix(string Severity, int Count, double? MedianDays, double? P90Days, double? MaxDays, int? TargetDays, int WithinTarget);

public sealed record OpenBySeverity(string Severity, int Open, int OverTarget, double? OldestDays);

/// <param name="WindowDays">Fixes counted from <c>GeneratedAt - WindowDays</c>.</param>
public sealed record ProjectMetrics(
    Guid ProjectId,
    string Project,
    DateTimeOffset GeneratedAt,
    int WindowDays,
    IReadOnlyList<OpenBySeverity> Open,
    IReadOnlyList<TimeToFix> Fixed,
    IReadOnlyDictionary<string, int> OpenByKind,
    IReadOnlyDictionary<string, int> ClosedWithoutFix,
    int NewInWindow);

/// <summary>
/// Open findings and time to fix per severity, counting each problem once (duplicates from other engines are left
/// out). Time to fix runs from first seen to the latest "fixed" event; findings fixed, reopened and fixed again count
/// from first seen, so the figure is conservative.
/// </summary>
public sealed class MetricsService(AppDbContext db, TimeProvider clock, IOptions<ReportOptions> options)
{
    public static readonly IReadOnlyList<string> Severities = ["critical", "high", "medium", "low", "info"];

    public async Task<ProjectMetrics?> ComputeAsync(Guid projectId, int windowDays, CancellationToken ct)
    {
        var project = await db.Projects.FindAsync([projectId], ct).ConfigureAwait(false);
        if (project is null)
        {
            return null;
        }

        windowDays = Math.Clamp(windowDays, 1, 3650);
        var now = clock.GetUtcNow();
        var from = now.AddDays(-windowDays);
        var targets = options.Value.FixTargetDays;

        var findings = await db.Findings.AsNoTracking()
            .Where(f => f.ProjectId == projectId && f.DuplicateOfId == null)
            .Select(f => new { f.Id, f.Kind, f.Severity, f.State, f.FirstSeen })
            .ToListAsync(ct).ConfigureAwait(false);
        var ids = findings.Select(f => f.Id).ToList();
        var fixedAt = await db.TriageEvents.AsNoTracking()
            .Where(t => ids.Contains(t.FindingId) && t.ToState == FindingStates.Fixed)
            .GroupBy(t => t.FindingId).Select(g => new { g.Key, At = g.Max(t => t.At) })
            .ToDictionaryAsync(x => x.Key, x => x.At, ct).ConfigureAwait(false);

        var openStates = FindingStates.Open.ToHashSet(StringComparer.Ordinal);
        var open = findings.Where(f => openStates.Contains(f.State)).ToList();

        var openBySeverity = Severities.Select(s =>
        {
            var list = open.Where(f => f.Severity == s).ToList();
            int? target = targets.TryGetValue(s, out var t) ? t : null;
            return new OpenBySeverity(s, list.Count,
                target is { } days ? list.Count(f => (now - f.FirstSeen).TotalDays > days) : 0,
                list.Count == 0 ? null : Math.Round(list.Max(f => (now - f.FirstSeen).TotalDays), 1));
        }).ToList();

        var fixedInWindow = findings
            .Where(f => f.State == FindingStates.Fixed && fixedAt.TryGetValue(f.Id, out var at) && at >= from)
            .Select(f => new { f.Severity, Days = Math.Max((fixedAt[f.Id] - f.FirstSeen).TotalDays, 0) })
            .ToList();
        var timeToFix = Severities.Select(s =>
        {
            var days = fixedInWindow.Where(f => f.Severity == s).Select(f => f.Days).Order().ToList();
            int? target = targets.TryGetValue(s, out var t) ? t : null;
            return new TimeToFix(s, days.Count, Percentile(days, 0.5), Percentile(days, 0.9), days.Count == 0 ? null : Math.Round(days[^1], 1),
                target, target is { } limit ? days.Count(d => d <= limit) : days.Count);
        }).ToList();

        var openByKind = open.GroupBy(f => f.Kind).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        var closedWithoutFix = findings
            .Where(f => f.State is FindingStates.FalsePositive or FindingStates.WontFix or FindingStates.AcceptedRisk)
            .GroupBy(f => f.State).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);

        return new ProjectMetrics(project.Id, project.Name, now, windowDays, openBySeverity, timeToFix, openByKind, closedWithoutFix,
            findings.Count(f => f.FirstSeen >= from));
    }

    /// <summary>Nearest-rank percentile of a sorted list, in days to one decimal.</summary>
    public static double? Percentile(IReadOnlyList<double> sorted, double p)
    {
        ArgumentNullException.ThrowIfNull(sorted);
        if (sorted.Count == 0)
        {
            return null;
        }

        var rank = (int)Math.Ceiling(p * sorted.Count);
        return Math.Round(sorted[Math.Clamp(rank - 1, 0, sorted.Count - 1)], 1);
    }
}
