using MrSecScan.Server.Notifications;

namespace MrSecScan.Server.Data;

/// <summary>Who a project role grant applies to.</summary>
public static class GrantSubjects
{
    public const string User = "user";
    public const string Group = "group";
    public const string ApiKey = "apiKey";

    public static readonly IReadOnlyList<string> All = [User, Group, ApiKey];
}

/// <summary>
/// An optional role on one project for an OIDC user, an OIDC group, or an API key.
/// The caller's global role still applies when it is higher.
/// </summary>
public sealed class ProjectRoleGrant
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid ProjectId { get; set; }

    /// <summary><see cref="GrantSubjects"/>.</summary>
    public required string SubjectKind { get; set; }

    /// <summary>OIDC subject, group claim value, API key name, or database API key id.</summary>
    public required string Subject { get; set; }

    /// <summary>viewer, triager or admin.</summary>
    public required string Role { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public required string CreatedBy { get; set; }
}

/// <summary>An API key created through the admin API. Only the SHA-256 hash is stored.</summary>
public sealed class StoredApiKey
{
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>Who or what uses the key; recorded as the actor in the audit trail.</summary>
    public required string Name { get; set; }

    /// <summary>Lower-case hex SHA-256 of the key.</summary>
    public required string Sha256 { get; set; }

    /// <summary>viewer, triager or admin.</summary>
    public required string Role { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public required string CreatedBy { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }
}

public sealed class Project
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public required string Name { get; set; }

    public string? RepositoryUrl { get; set; }

    /// <summary>Only scans of this branch or depot path mark findings fixed or reopened.</summary>
    public string DefaultBranch { get; set; } = "main";

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>YouTrack project short name (e.g. "SEC") to sync findings with; null disables sync.</summary>
    public string? YouTrackProject { get; set; }

    /// <summary>Lowest severity that gets a YouTrack issue.</summary>
    public string YouTrackMinSeverity { get; set; } = "high";

    /// <summary>Webhook for this project's finding notifications. Null uses the global webhook.</summary>
    public string? NotificationWebhookUrl { get; set; }

    /// <summary><c>slack</c> or <c>teams</c>. Null uses the global webhook format.</summary>
    public string? NotificationWebhookFormat { get; set; }
}

/// <summary>A finding notification held for the daily digest.</summary>
public sealed class NotificationDigestItem
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public DateTimeOffset CreatedAt { get; set; }

    public required string Event { get; set; }

    public required string Text { get; set; }

    public required string Project { get; set; }

    public Guid FindingId { get; set; }

    public required string Title { get; set; }

    public required string Severity { get; set; }

    public required string Path { get; set; }

    public int Line { get; set; }

    public DateOnly? Expires { get; set; }

    public string? YouTrackIssueId { get; set; }

    public NotificationEvent ToEvent() =>
        new(Event, Text, Project, FindingId, Title, Severity, Path, Line, Expires, YouTrackIssueId);
}

/// <summary>One row recording the UTC date of the last digest send.</summary>
public sealed class NotificationDigestState
{
    public int Id { get; set; } = 1;

    public DateOnly? LastSentOn { get; set; }
}

public sealed class Scan
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid ProjectId { get; set; }

    public Project? Project { get; set; }

    public required string Branch { get; set; }

    public string? Commit { get; set; }

    public DateTimeOffset UploadedAt { get; set; } = DateTimeOffset.UtcNow;

    public string UploadedBy { get; set; } = string.Empty;

    /// <summary>Engines that ran in this scan. Only their findings can be auto-fixed.</summary>
    public List<string> Engines { get; set; } = [];

    public int TotalFindings { get; set; }

    public int NewFindings { get; set; }

    public int FixedFindings { get; set; }

    public int ReopenedFindings { get; set; }

    /// <summary>Original SARIF, kept for audit. Moves to object storage later.</summary>
    public required string Sarif { get; set; }

    /// <summary>CycloneDX SBOM, if uploaded.</summary>
    public string? Sbom { get; set; }
}

/// <summary>
/// One component from a project's latest default-branch SBOM. Replaced when a later default-branch scan includes an SBOM.
/// </summary>
public sealed class SbomComponent
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid ProjectId { get; set; }

    public Guid ScanId { get; set; }

    public required string Name { get; set; }

    public string? Version { get; set; }

    public string? Purl { get; set; }

    public string? Licence { get; set; }

    /// <summary>CycloneDX scope, for example <c>excluded</c> for development and test dependencies.</summary>
    public string? Scope { get; set; }
}

public sealed class Finding
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid ProjectId { get; set; }

    public required string Fingerprint { get; set; }

    /// <summary>sast | dependency_vuln | licence.</summary>
    public required string Kind { get; set; }

    public required string Engine { get; set; }

    public required string RuleId { get; set; }

    public required string Title { get; set; }

    public required string Severity { get; set; }

    public string State { get; set; } = FindingStates.New;

    public string? StateReason { get; set; }

    public DateOnly? AcceptedRiskExpires { get; set; }

    /// <summary>
    /// Set when another engine reports the same problem (same file, line and CWE): the primary finding of the group.
    /// Recomputed on every upload; see <see cref="Ingestion.Deduplicator"/>.
    /// </summary>
    public Guid? DuplicateOfId { get; set; }

    /// <summary>The expiry date that an "expiring soon" warning was last sent for, so each date is warned once.</summary>
    public DateOnly? RiskExpiryWarnedFor { get; set; }

    public required string Path { get; set; }

    public int Line { get; set; }

    public List<string> Cwes { get; set; } = [];

    public string? Purl { get; set; }

    /// <summary>Other ids of a dependency vulnerability (CVE, GHSA), from OSV.</summary>
    public List<string> Aliases { get; set; } = [];

    /// <summary>Package versions that fix a dependency vulnerability.</summary>
    public List<string> FixedVersions { get; set; } = [];

    /// <summary>
    /// Optional VEX justification (CycloneDX impactAnalysisJustification) for why a dependency vulnerability does not
    /// affect the product. Set with triage; see <see cref="VexJustifications"/>.
    /// </summary>
    public string? VexJustification { get; set; }

    public DateTimeOffset FirstSeen { get; set; }

    public DateTimeOffset LastSeen { get; set; }

    /// <summary>Commit or Perforce changelist of the scan that first recorded this finding.</summary>
    public string? IntroducedCommit { get; set; }

    /// <summary>
    /// Commit or Perforce changelist of the default-branch scan that last marked this finding fixed.
    /// Cleared when a scan reopens the finding.
    /// </summary>
    public string? FixedCommit { get; set; }

    public Guid LastScanId { get; set; }

    /// <summary>Readable YouTrack issue id, e.g. "SEC-12".</summary>
    public string? YouTrackIssueId { get; set; }

    /// <summary>YouTrack command to apply at the next sync (for example after an accepted risk expired).</summary>
    public string? YouTrackPendingCommand { get; set; }

    /// <summary>YouTrack comment to add at the next sync, with or without <see cref="YouTrackPendingCommand"/>.</summary>
    public string? YouTrackPendingComment { get; set; }

    /// <summary>The YouTrack state last read by the sync; a change triggers triage from YouTrack.</summary>
    public string? YouTrackLastState { get; set; }

    /// <summary>The mrSecScan state (fixed/reopened) last pushed to YouTrack.</summary>
    public string? YouTrackPushedState { get; set; }

    /// <summary>True when a CVE alias is on the CISA Known Exploited Vulnerabilities catalogue.</summary>
    public bool KnownExploited { get; set; }
}

/// <summary>One CVE from the CISA KEV catalogue currently stored by the server.</summary>
public sealed class KevEntry
{
    public required string CveId { get; set; }
}

/// <summary>When the KEV catalogue was last refreshed. A single row with <see cref="Id"/> 1.</summary>
public sealed class KevCatalogState
{
    public int Id { get; set; } = 1;

    public DateTimeOffset FetchedAt { get; set; }

    public required string Source { get; set; }

    public int EntryCount { get; set; }
}

public sealed class FindingOccurrence
{
    public long Id { get; set; }

    public Guid FindingId { get; set; }

    public Guid ScanId { get; set; }

    public required string Path { get; set; }

    public int Line { get; set; }
}

/// <summary>Append-only audit of every state change, manual or automatic.</summary>
public sealed class TriageEvent
{
    public long Id { get; set; }

    public Guid FindingId { get; set; }

    public string? FromState { get; set; }

    public required string ToState { get; set; }

    public required string Actor { get; set; }

    public string? Reason { get; set; }

    public DateTimeOffset At { get; set; } = DateTimeOffset.UtcNow;
}

public static class FindingStates
{
    public const string New = "new";
    public const string Confirmed = "confirmed";
    public const string FalsePositive = "false_positive";
    public const string AcceptedRisk = "accepted_risk";
    public const string WontFix = "wont_fix";
    public const string Fixed = "fixed";
    public const string Reopened = "reopened";

    public const string SystemActor = "mrsecscan";

    /// <summary>States a person may set. fixed and reopened are set only by scans.</summary>
    public static readonly IReadOnlySet<string> Manual = new HashSet<string> { New, Confirmed, FalsePositive, AcceptedRisk, WontFix };

    /// <summary>States that need a written reason.</summary>
    public static readonly IReadOnlySet<string> NeedReason = new HashSet<string> { FalsePositive, AcceptedRisk, WontFix };

    /// <summary>States that still need attention. A list (not a set) so EF Core can translate <c>Contains</c> to SQL.</summary>
    public static readonly IReadOnlyList<string> Open = [New, Confirmed, Reopened];
}

/// <summary>CycloneDX 1.6 impactAnalysisJustification values, accepted on triage of dependency findings.</summary>
public static class VexJustifications
{
    public static readonly IReadOnlyList<string> All =
    [
        "code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency", "requires_environment",
        "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control",
    ];
}

public static class Severities
{
    public static readonly IReadOnlyList<string> All = ["critical", "high", "medium", "low", "info"];

    /// <summary>The given severity and every more severe one, e.g. "high" gives critical and high.</summary>
    public static IReadOnlyList<string> AtOrAbove(string severity)
    {
        var index = All.ToList().IndexOf(severity);
        return index < 0 ? [] : All.Take(index + 1).ToList();
    }

    public static int Rank(string severity)
    {
        var index = All.ToList().IndexOf(severity);
        return index < 0 ? All.Count : index;
    }
}
