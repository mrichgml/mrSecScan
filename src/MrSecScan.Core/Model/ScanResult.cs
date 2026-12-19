namespace MrSecScan.Core.Model;

/// <summary>Output of one engine run.</summary>
public sealed record EngineRun(
    string Engine,
    string? EngineVersion,
    IReadOnlyList<RawFinding> Findings,
    IReadOnlyList<string> Warnings,
    TimeSpan Duration);

/// <summary>Output of a full scan across engines, after fingerprinting.</summary>
public sealed record ScanResult(
    string Root,
    DateTimeOffset StartedAt,
    DateTimeOffset FinishedAt,
    IReadOnlyList<EngineRun> Runs,
    IReadOnlyList<Finding> Findings);
