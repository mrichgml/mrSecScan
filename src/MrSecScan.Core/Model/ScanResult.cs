namespace MrSecScan.Core.Model;

/// <summary>Output of one engine run.</summary>
public sealed record EngineRun(
    string Engine,
    string? EngineVersion,
    IReadOnlyList<RawFinding> Findings,
    IReadOnlyList<string> Warnings,
    TimeSpan Duration,
    IReadOnlyList<Component>? Components = null);

/// <summary>Output of a full scan across engines, after fingerprinting.</summary>
public sealed record ScanResult(
    string Root,
    DateTimeOffset StartedAt,
    DateTimeOffset FinishedAt,
    IReadOnlyList<EngineRun> Runs,
    IReadOnlyList<Finding> Findings)
{
    /// <summary>All third-party components found by any engine, de-duplicated by purl.</summary>
    public IReadOnlyList<Component> Components { get; } =
        Runs.SelectMany(r => r.Components ?? []).DistinctBy(c => c.Purl).OrderBy(c => c.Purl, StringComparer.Ordinal).ToList();

    /// <summary>Dependency relationships read from lock files and Maven or Gradle trees. Empty when none were found.</summary>
    public MrSecScan.Core.Sbom.DependencyGraph Graph { get; init; } = MrSecScan.Core.Sbom.DependencyGraph.Empty;
}
