namespace MrSecScan.VisualStudio.Core;

/// <summary>Client-side filters for the findings list. Work on local SARIF and on server results.</summary>
public static class FindingFilters
{
    public const string All = "all";

    public static IReadOnlyList<Finding> Apply(
        IEnumerable<Finding> findings,
        bool showTriaged,
        string? severity = null,
        string? engine = null)
    {
        ArgumentNullException.ThrowIfNull(findings);
        var severityFilter = Active(severity);
        var engineFilter = Active(engine);
        return findings.Where(finding =>
            (showTriaged || finding.IsOpen) &&
            (severityFilter is null || string.Equals(finding.Severity.ToWire(), severityFilter, StringComparison.OrdinalIgnoreCase)) &&
            (engineFilter is null || string.Equals(finding.Engine, engineFilter, StringComparison.Ordinal))).ToList();
    }

    public static IReadOnlyList<string> Engines(IEnumerable<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);
        return findings.Select(f => f.Engine).Where(e => !string.IsNullOrWhiteSpace(e)).Distinct(StringComparer.Ordinal).OrderBy(e => e, StringComparer.Ordinal).ToList();
    }

    private static string? Active(string? value)
    {
        var trimmed = value?.Trim();
        return string.IsNullOrEmpty(trimmed) || string.Equals(trimmed, All, StringComparison.OrdinalIgnoreCase) ? null : trimmed;
    }
}
