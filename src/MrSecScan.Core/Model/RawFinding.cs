namespace MrSecScan.Core.Model;

/// <summary>A single issue reported by an engine, before fingerprinting.</summary>
/// <param name="Engine">Engine name, e.g. "cppcheck".</param>
/// <param name="RuleId">Engine-specific rule identifier.</param>
/// <param name="Message">Human readable description.</param>
/// <param name="Severity">Unified severity after mapping.</param>
/// <param name="Location">Where the issue is.</param>
/// <param name="Cwes">CWE identifiers in the form "CWE-123".</param>
public sealed record RawFinding(
    string Engine,
    string RuleId,
    string Message,
    Severity Severity,
    SourceLocation Location,
    IReadOnlyList<string> Cwes);

/// <param name="Path">Path relative to the scan root, using forward slashes.</param>
/// <param name="StartLine">1-based line.</param>
/// <param name="StartColumn">1-based column, if known.</param>
/// <param name="LogicalLocation">Function/method/class, if the engine reports it.</param>
public sealed record SourceLocation(
    string Path,
    int StartLine,
    int? StartColumn = null,
    string? LogicalLocation = null);
