namespace MrSecScan.VisualStudio.Core;

/// <summary>Severity names as used on the wire by the CLI and server. Ordered most severe first.</summary>
public enum Severity
{
    Critical,
    High,
    Medium,
    Low,
    Info,
}

public static class SeverityNames
{
    public static string ToWire(this Severity severity) => severity switch
    {
        Severity.Critical => "critical",
        Severity.High => "high",
        Severity.Medium => "medium",
        Severity.Low => "low",
        _ => "info",
    };

    public static Severity FromWire(string? value) => value?.ToUpperInvariant() switch
    {
        "CRITICAL" => Severity.Critical,
        "HIGH" => Severity.High,
        "MEDIUM" => Severity.Medium,
        "LOW" => Severity.Low,
        _ => Severity.Info,
    };

    /// <summary>Fallback for SARIF from other tools, which only has a result level.</summary>
    public static Severity FromSarifLevel(string? level) => level switch
    {
        "error" => Severity.High,
        "warning" => Severity.Medium,
        "note" => Severity.Low,
        _ => Severity.Info,
    };
}

/// <summary>
/// One finding as shown in Visual Studio, from either a local SARIF file or the mrSecScan server.
/// <see cref="Path"/> is relative to the repository root with forward slashes. <see cref="Id"/> is the server's id
/// and is null for local results, which cannot be triaged until they are uploaded.
/// </summary>
public sealed record Finding
{
    public string? Id { get; init; }
    public required string Fingerprint { get; init; }
    public required string Engine { get; init; }
    public required string RuleId { get; init; }
    public required string Title { get; init; }
    public Severity Severity { get; init; }
    public string State { get; init; } = TriageStates.New;
    public string Kind { get; init; } = "sast";
    public string Path { get; init; } = "";
    public int Line { get; init; } = 1;
    public int? Column { get; init; }
    public IReadOnlyList<string> Cwes { get; init; } = [];
    public string? Purl { get; init; }
    public IReadOnlyList<string> FixedVersions { get; init; } = [];
    public string? StateReason { get; init; }
    public string? AcceptedRiskExpires { get; init; }
    public string? YouTrackIssueId { get; init; }

    /// <summary>Server id of the primary finding when another engine reports the same problem (ADR 0014).</summary>
    public string? DuplicateOfId { get; init; }

    /// <summary>Optional VEX justification recorded with triage of a dependency finding.</summary>
    public string? VexJustification { get; init; }

    /// <summary>Commit or Perforce changelist that first recorded this finding.</summary>
    public string? IntroducedCommit { get; init; }

    /// <summary>Commit or Perforce changelist that last marked this finding fixed.</summary>
    public string? FixedCommit { get; init; }

    public bool IsOpen => TriageStates.Open.Contains(State);

    public bool IsDependency => Kind == FindingKinds.DependencyVuln;
}
