namespace MrSecScan.Server.Regulatory;

/// <summary>State of one reporting stage.</summary>
public static class StageStates
{
    /// <summary>Due date known, not yet reached, outside the warning window.</summary>
    public const string Pending = "pending";
    public const string DueSoon = "due_soon";
    public const string Overdue = "overdue";
    public const string Submitted = "submitted";
    public const string SubmittedLate = "submitted_late";

    /// <summary>The deadline has not started yet (final report before a fix exists or before the notification).</summary>
    public const string NotStarted = "not_started";
}

public sealed record StageDeadline(string Stage, DateTimeOffset? DueAt, DateTimeOffset? SubmittedAt, string State);

/// <summary>
/// Deadlines, from Regulation (EU) 2024/2847 Art. 14 and Directive (EU) 2022/2555 Art. 23:
/// <list type="bullet">
/// <item>Early warning: 24 hours after becoming aware.</item>
/// <item>Notification: 72 hours after becoming aware.</item>
/// <item>Final report, actively exploited vulnerability (CRA): 14 days after a corrective or mitigating measure is available.</item>
/// <item>Final report, severe incident (CRA) or significant incident (NIS2): one month after the notification was submitted.</item>
/// </list>
/// </summary>
public static class ReportingClock
{
    public static readonly TimeSpan EarlyWarning = TimeSpan.FromHours(24);
    public static readonly TimeSpan Notification = TimeSpan.FromHours(72);
    public static readonly TimeSpan VulnerabilityFinalReport = TimeSpan.FromDays(14);

    public static DateTimeOffset? DueAt(RegulatoryCase c, string stage)
    {
        ArgumentNullException.ThrowIfNull(c);
        return stage switch
        {
            ReportStages.EarlyWarning => c.AwareAt + EarlyWarning,
            ReportStages.Notification => c.AwareAt + Notification,
            ReportStages.FinalReport when c.Kind == CaseKinds.ActivelyExploitedVulnerability => c.CorrectiveMeasureAvailableAt + VulnerabilityFinalReport,
            ReportStages.FinalReport => c.NotificationSubmittedAt?.AddMonths(1),
            _ => null,
        };
    }

    public static DateTimeOffset? SubmittedAt(RegulatoryCase c, string stage)
    {
        ArgumentNullException.ThrowIfNull(c);
        return stage switch
        {
            ReportStages.EarlyWarning => c.EarlyWarningSubmittedAt,
            ReportStages.Notification => c.NotificationSubmittedAt,
            ReportStages.FinalReport => c.FinalReportSubmittedAt,
            ReportStages.UsersInformed => c.UsersInformedAt,
            _ => null,
        };
    }

    public static StageDeadline Evaluate(RegulatoryCase c, string stage, DateTimeOffset now, TimeSpan warnBefore)
    {
        var due = DueAt(c, stage);
        var submitted = SubmittedAt(c, stage);
        string state;
        if (submitted is { } s)
        {
            state = due is { } d && s > d ? StageStates.SubmittedLate : StageStates.Submitted;
        }
        else if (due is null)
        {
            state = StageStates.NotStarted;
        }
        else if (now >= due)
        {
            state = StageStates.Overdue;
        }
        else
        {
            state = now >= due - warnBefore ? StageStates.DueSoon : StageStates.Pending;
        }

        return new StageDeadline(stage, due, submitted, state);
    }

    public static IReadOnlyList<StageDeadline> EvaluateAll(RegulatoryCase c, DateTimeOffset now, TimeSpan warnBefore)
        => ReportStages.Timed.Select(stage => Evaluate(c, stage, now, warnBefore)).ToList();

    /// <summary>The earliest deadline not yet met, or null.</summary>
    public static StageDeadline? Next(RegulatoryCase c, DateTimeOffset now, TimeSpan warnBefore)
        => EvaluateAll(c, now, warnBefore).Where(s => s.SubmittedAt is null && s.DueAt is not null).MinBy(s => s.DueAt);
}
