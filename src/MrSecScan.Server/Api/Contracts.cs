namespace MrSecScan.Server.Api;

public sealed record CreateProjectRequest(string Name, string? RepositoryUrl, string? DefaultBranch);

public sealed record ProjectDto(Guid Id, string Name, string? RepositoryUrl, string DefaultBranch, DateTimeOffset CreatedAt,
    string? YouTrackProject = null, string YouTrackMinSeverity = "high",
    bool NotificationWebhookConfigured = false, string? NotificationWebhookFormat = null);

/// <param name="WebhookUrl">Project webhook URL, or null to use the global webhook. The URL is not returned by GET.</param>
/// <param name="WebhookFormat"><c>slack</c>, <c>teams</c>, or null to use the global format.</param>
public sealed record NotificationSettingsRequest(string? WebhookUrl, string? WebhookFormat);

/// <param name="Project">YouTrack project short name, or null to turn sync off.</param>
/// <param name="MinSeverity">Lowest severity that gets an issue (default high).</param>
public sealed record YouTrackSettingsRequest(string? Project, string? MinSeverity);

/// <param name="Project">Project name; created on first upload if it does not exist.</param>
/// <param name="Sarif">SARIF 2.1.0 produced by the mrSecScan CLI.</param>
/// <param name="Sbom">Optional CycloneDX or SPDX 2.3 SBOM. SPDX uploads are stored as CycloneDX.</param>
public sealed record UploadScanRequest(string Project, string? Branch, string? Commit, string Sarif, string? Sbom);

public sealed record ScanDto(Guid Id, Guid ProjectId, string Branch, string? Commit, DateTimeOffset UploadedAt, string UploadedBy,
    IReadOnlyList<string> Engines, int Total, int New, int Fixed, int Reopened, bool HasSbom);

public sealed record FindingDto(Guid Id, Guid ProjectId, string Fingerprint, string Kind, string Engine, string RuleId, string Title,
    string Severity, string State, string? StateReason, DateOnly? AcceptedRiskExpires, string Path, int Line,
    IReadOnlyList<string> Cwes, string? Purl, DateTimeOffset FirstSeen, DateTimeOffset LastSeen, string? YouTrackIssueId,
    string? YouTrackState = null, IReadOnlyList<string>? Aliases = null, IReadOnlyList<string>? FixedVersions = null,
    string? VexJustification = null, Guid? DuplicateOfId = null,
    string? IntroducedCommit = null, string? FixedCommit = null, bool KnownExploited = false);

public sealed record KevStatusDto(int Entries, DateTimeOffset? FetchedAt, string? Source);

public sealed record KevRefreshDto(int Entries, int Flagged, DateTimeOffset FetchedAt, string Source, string? Error);

/// <param name="Justification">Optional VEX justification for dependency findings (see <see cref="Data.VexJustifications"/>).</param>
public sealed record TriageRequest(string State, string? Reason, DateOnly? Expires, string? Justification = null);

public sealed record TriageEventDto(string? FromState, string ToState, string Actor, string? Reason, DateTimeOffset At);

/// <summary>A project whose latest default-branch SBOM contains the searched component.</summary>
public sealed record ComponentUseDto(
    Guid ProjectId,
    string Project,
    string Name,
    string? Version,
    string? Purl,
    string? Licence,
    string? Scope,
    Guid ScanId,
    string? Commit);
