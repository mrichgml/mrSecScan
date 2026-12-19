namespace MrSecScan.Core.Model;

/// <summary>A single issue reported by an engine, before fingerprinting.</summary>
/// <param name="Engine">Engine name, e.g. "cppcheck".</param>
/// <param name="RuleId">Engine-specific rule identifier.</param>
/// <param name="Message">Human readable description.</param>
/// <param name="Severity">Unified severity after mapping.</param>
/// <param name="Location">Where the issue is.</param>
/// <param name="Cwes">CWE identifiers in the form "CWE-123".</param>
/// <param name="Kind">What sort of issue this is; drives fingerprinting.</param>
/// <param name="Dependency">Details for <see cref="FindingKind.DependencyVulnerability"/> findings.</param>
public sealed record RawFinding(
    string Engine,
    string RuleId,
    string Message,
    Severity Severity,
    SourceLocation Location,
    IReadOnlyList<string> Cwes,
    FindingKind Kind = FindingKind.Sast,
    DependencyDetails? Dependency = null,
    LicenceDetails? Licence = null);

/// <summary>A component whose licence is not allowed outright by policy.</summary>
/// <param name="Purl">Package URL including version.</param>
/// <param name="Expression">SPDX expression found, or null if none.</param>
/// <param name="Decision">Policy outcome.</param>
public sealed record LicenceDetails(string Purl, string? Expression, Licensing.LicenceDecision Decision)
{
    public string PurlWithoutVersion => new DependencyDetails(Purl, [], null, [], false).PurlWithoutVersion;
}

public enum FindingKind
{
    Sast,
    DependencyVulnerability,
    Licence,
}

/// <summary>A known vulnerability in a third-party component.</summary>
/// <param name="Purl">Package URL including version.</param>
/// <param name="Aliases">Other identifiers for the same advisory (CVE, GHSA, OSV).</param>
/// <param name="CvssScore">Highest CVSS base score, if known.</param>
/// <param name="FixedVersions">Versions that fix the issue.</param>
/// <param name="KnownExploited">Listed in CISA's Known Exploited Vulnerabilities catalogue.</param>
public sealed record DependencyDetails(
    string Purl,
    IReadOnlyList<string> Aliases,
    double? CvssScore,
    IReadOnlyList<string> FixedVersions,
    bool KnownExploited)
{
    /// <summary>Purl without the version, so upgrading a component keeps the finding identity until it is fixed.</summary>
    public string PurlWithoutVersion
    {
        get
        {
            var at = Purl.LastIndexOf('@');
            var cut = at > 0 ? Purl[..at] : Purl;
            var query = cut.IndexOfAny(['?', '#']);
            return query > 0 ? cut[..query] : cut;
        }
    }
}

/// <param name="Path">Path relative to the scan root, using forward slashes.</param>
/// <param name="StartLine">1-based line.</param>
/// <param name="StartColumn">1-based column, if known.</param>
/// <param name="LogicalLocation">Function/method/class, if the engine reports it.</param>
public sealed record SourceLocation(
    string Path,
    int StartLine,
    int? StartColumn = null,
    string? LogicalLocation = null);
