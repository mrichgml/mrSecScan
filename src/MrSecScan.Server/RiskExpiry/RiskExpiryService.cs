using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;
using MrSecScan.Server.Integrations.YouTrack;
using MrSecScan.Server.Notifications;

namespace MrSecScan.Server.RiskExpiry;

/// <summary>Settings for the accepted-risk expiry job. Section <c>MrSecScan:RiskExpiry</c>.</summary>
public sealed class RiskExpiryOptions
{
    public const string Section = "MrSecScan:RiskExpiry";

    /// <summary>How often the background job runs. 0 turns the job off (use the API to run it).</summary>
    public int CheckIntervalMinutes { get; set; } = 60;

    /// <summary>Warn this many days before an accepted risk expires. 0 turns warnings off.</summary>
    public int WarnDaysBefore { get; set; } = 14;
}

public sealed record RiskExpiryResult(int Expired, int Warned, IReadOnlyList<string> Errors);

/// <summary>
/// Reopens accepted risks whose expiry date has come (state <c>confirmed</c>, audited with actor <c>mrsecscan</c>) and
/// warns before they expire. Each warning or expiry goes to the notification webhook and, for findings linked to
/// YouTrack, is queued as a comment (plus the reopened command on expiry) for the next YouTrack sync.
/// </summary>
public sealed class RiskExpiryService(
    AppDbContext db,
    NotificationDispatcher notifier,
    IOptionsMonitor<RiskExpiryOptions> options,
    IOptionsMonitor<YouTrackOptions> youTrackOptions,
    TimeProvider clock)
{
    public async Task<RiskExpiryResult> RunAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var warnUntil = today.AddDays(Math.Max(options.CurrentValue.WarnDaysBefore, 0));
        var errors = new List<string>();

        var candidates = await db.Findings
            .Where(f => f.State == FindingStates.AcceptedRisk && f.AcceptedRiskExpires != null && f.AcceptedRiskExpires <= warnUntil)
            .OrderBy(f => f.AcceptedRiskExpires)
            .ToListAsync(ct).ConfigureAwait(false);
        var projectNames = await db.Projects.ToDictionaryAsync(p => p.Id, p => p.Name, ct).ConfigureAwait(false);

        int expired = 0, warned = 0;
        foreach (var finding in candidates)
        {
            var expires = finding.AcceptedRiskExpires!.Value;
            var project = projectNames.GetValueOrDefault(finding.ProjectId, "?");
            if (expires <= today)
            {
                var previousReason = finding.StateReason;
                var message = $"Accepted risk expired on {expires:yyyy-MM-dd}; the decision needs a review. Previous reason: {previousReason ?? "none"}";
                db.TriageEvents.Add(new TriageEvent
                {
                    FindingId = finding.Id,
                    FromState = finding.State,
                    ToState = FindingStates.Confirmed,
                    Actor = FindingStates.SystemActor,
                    Reason = message,
                    At = now,
                });
                finding.State = FindingStates.Confirmed;
                finding.StateReason = message.Length > 2000 ? message[..2000] : message;
                finding.AcceptedRiskExpires = null;
                finding.VexJustification = null;
                finding.RiskExpiryWarnedFor = null;
                if (finding.YouTrackIssueId is not null)
                {
                    finding.YouTrackPendingCommand = youTrackOptions.CurrentValue.ReopenedCommand;
                    finding.YouTrackPendingComment = $"mrSecScan: {message}";
                }

                if (finding.DuplicateOfId is null)
                {
                    await NotifyAsync("accepted_risk.expired", $"[mrSecScan] {project}: accepted risk expired, needs review: {finding.Title} ({finding.Path}:{finding.Line})", project, finding, expires, errors, ct).ConfigureAwait(false);
                }

                expired++;
            }
            else if (finding.RiskExpiryWarnedFor != expires && options.CurrentValue.WarnDaysBefore > 0)
            {
                var days = expires.DayNumber - today.DayNumber;
                var text = $"[mrSecScan] {project}: accepted risk expires in {days} day{(days == 1 ? "" : "s")} ({expires:yyyy-MM-dd}): {finding.Title} ({finding.Path}:{finding.Line})";
                // Duplicates of another engine's finding are covered by the primary's notification.
                if (finding.DuplicateOfId is null && !await NotifyAsync("accepted_risk.expiring", text, project, finding, expires, errors, ct).ConfigureAwait(false))
                {
                    continue; // try again next run
                }

                if (finding.YouTrackIssueId is not null && finding.YouTrackPendingCommand is null)
                {
                    finding.YouTrackPendingComment = $"mrSecScan: the accepted risk on this finding expires on {expires:yyyy-MM-dd}. Review the decision before then, or it will be reopened.";
                }

                finding.RiskExpiryWarnedFor = expires;
                warned++;
            }
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return new RiskExpiryResult(expired, warned, errors);
    }

    private async Task<bool> NotifyAsync(string kind, string text, string project, Finding finding, DateOnly expires, List<string> errors, CancellationToken ct)
    {
        try
        {
            await notifier.SendAsync(new NotificationEvent(kind, text, project, finding.Id, finding.Title, finding.Severity, finding.Path, finding.Line, expires, finding.YouTrackIssueId), ct).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or TaskCanceledException)
        {
            errors.Add($"Notification for finding {finding.Id} failed: {ex.Message}");
            return false;
        }
    }
}
