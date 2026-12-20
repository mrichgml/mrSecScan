namespace MrSecScan.Server.Regulatory;

/// <summary>
/// Something the manufacturer must report to authorities on a deadline: an actively exploited vulnerability or a
/// severe incident under the EU Cyber Resilience Act (Art. 14), or a significant incident under NIS2 (Art. 23).
/// mrSecScan keeps the clock, the drafts and the record; the reports themselves are submitted by a person on the
/// authority's platform (ENISA's Single Reporting Platform has no API yet).
/// </summary>
public sealed class RegulatoryCase
{
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary><see cref="CaseKinds"/>.</summary>
    public required string Kind { get; set; }

    /// <summary><see cref="Regimes"/>.</summary>
    public required string Regime { get; set; }

    public required string Title { get; set; }

    public required string ProductName { get; set; }

    public string? ProductVersions { get; set; }

    /// <summary>When the organisation became aware. The 24 and 72 hour deadlines count from here.</summary>
    public DateTimeOffset AwareAt { get; set; }

    public DateTimeOffset OpenedAt { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    public Guid? ProjectId { get; set; }

    /// <summary>The public portal report that led to this case, if any.</summary>
    public Guid? VulnerabilityReportId { get; set; }

    public string? CveId { get; set; }

    /// <summary>EU Vulnerability Database id, for example EUVD-2026-12345.</summary>
    public string? EuvdId { get; set; }

    /// <summary>What happened: vulnerability and exploitation details, or the nature of the incident.</summary>
    public string? Details { get; set; }

    /// <summary>Severity and impact, in the manufacturer's words.</summary>
    public string? SeverityAndImpact { get; set; }

    /// <summary>Malicious actor, if known (vulnerabilities).</summary>
    public string? MaliciousActor { get; set; }

    /// <summary>Nature of the exploit (vulnerabilities).</summary>
    public string? NatureOfExploit { get; set; }

    /// <summary>Likely threat or root cause (incidents).</summary>
    public string? RootCause { get; set; }

    /// <summary>Mitigations users can apply now, and measures taken or under way.</summary>
    public string? Mitigations { get; set; }

    /// <summary>The fix or other corrective measure, once there is one.</summary>
    public string? CorrectiveMeasure { get; set; }

    /// <summary>When the corrective measure became available. The vulnerability final report is due 14 days later.</summary>
    public DateTimeOffset? CorrectiveMeasureAvailableAt { get; set; }

    /// <summary>EU member states where the product is made available (free text, for the notification).</summary>
    public string? MemberStates { get; set; }

    public DateTimeOffset? EarlyWarningSubmittedAt { get; set; }

    public DateTimeOffset? NotificationSubmittedAt { get; set; }

    public DateTimeOffset? FinalReportSubmittedAt { get; set; }

    /// <summary>When impacted users were informed (CRA Art. 14(8): without undue delay).</summary>
    public DateTimeOffset? UsersInformedAt { get; set; }

    /// <summary>Reference the authority's platform gave the report.</summary>
    public string? AuthorityReference { get; set; }

    public DateTimeOffset? ClosedAt { get; set; }

    public string? CloseReason { get; set; }

    /// <summary>Alerts already sent, as "stage:due_soon" or "stage:overdue", so each is sent once.</summary>
    public List<string> SentAlerts { get; set; } = [];
}

/// <summary>Audit trail of a <see cref="RegulatoryCase"/>.</summary>
public sealed class RegulatoryCaseEvent
{
    public long Id { get; set; }

    public Guid CaseId { get; set; }

    /// <summary>opened, updated, submitted, closed.</summary>
    public required string Action { get; set; }

    public string? Stage { get; set; }

    public required string Actor { get; set; }

    public string? Note { get; set; }

    public DateTimeOffset At { get; set; }
}

public static class CaseKinds
{
    public const string ActivelyExploitedVulnerability = "actively_exploited_vulnerability";
    public const string SevereIncident = "severe_incident";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { ActivelyExploitedVulnerability, SevereIncident };

    public static string Label(string kind) => kind switch
    {
        ActivelyExploitedVulnerability => "Actively exploited vulnerability",
        SevereIncident => "Severe incident",
        _ => kind,
    };
}

public static class Regimes
{
    /// <summary>EU Cyber Resilience Act, Regulation (EU) 2024/2847, Article 14.</summary>
    public const string Cra = "cra";

    /// <summary>NIS2 Directive (EU) 2022/2555, Article 23 (significant incidents only).</summary>
    public const string Nis2 = "nis2";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { Cra, Nis2 };
}

public static class ReportStages
{
    public const string EarlyWarning = "early_warning";
    public const string Notification = "notification";
    public const string FinalReport = "final_report";

    /// <summary>Informing impacted users. No fixed deadline ("without undue delay"); recorded, not timed.</summary>
    public const string UsersInformed = "users_informed";

    public static readonly IReadOnlyList<string> Timed = [EarlyWarning, Notification, FinalReport];

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { EarlyWarning, Notification, FinalReport, UsersInformed };

    public static string Label(string stage) => stage switch
    {
        EarlyWarning => "Early warning",
        Notification => "Notification",
        FinalReport => "Final report",
        UsersInformed => "Users informed",
        _ => stage,
    };
}

public static class CaseLimits
{
    public const int Title = 200;
    public const int ShortText = 200;
    public const int LongText = 8000;
}
