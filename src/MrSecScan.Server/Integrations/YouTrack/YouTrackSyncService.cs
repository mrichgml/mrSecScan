using System.Globalization;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Integrations.YouTrack;

public sealed record YouTrackSyncResult(int Created, int Linked, int PulledFromYouTrack, int PushedToYouTrack, IReadOnlyList<string> Errors);

/// <summary>
/// Two-way sync between a project's findings and YouTrack issues:
/// 1. pull: a changed YouTrack state that is listed in StateMap becomes a triage decision (audited, actor "youtrack");
/// 2. push: findings that scans marked fixed or reopened update their issue with a command and a comment, and queued
///    notes (for example an accepted risk that is about to expire or has expired) are sent;
/// 3. create: open findings at or above the project's minimum severity get an issue (at most MaxIssuesPerSync per run).
/// Errors on one finding are collected and do not stop the rest.
/// </summary>
public sealed class YouTrackSyncService(AppDbContext db, YouTrackClient youTrack, IOptionsMonitor<YouTrackOptions> options, TimeProvider clock)
{
    public const string Actor = "youtrack";

    public async Task<YouTrackSyncResult> SyncAsync(Project project, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(project);
        if (string.IsNullOrWhiteSpace(project.YouTrackProject))
        {
            return new YouTrackSyncResult(0, 0, 0, 0, ["YouTrack sync is not enabled for this project."]);
        }

        var settings = options.CurrentValue;
        var errors = new List<string>();
        var pulled = await PullAsync(project, settings, errors, ct).ConfigureAwait(false);
        var pushed = await PushAsync(project, settings, errors, ct).ConfigureAwait(false);
        var (created, linked) = await CreateAsync(project, settings, errors, ct).ConfigureAwait(false);
        return new YouTrackSyncResult(created, linked, pulled, pushed, errors);
    }

    private async Task<int> PullAsync(Project project, YouTrackOptions settings, List<string> errors, CancellationToken ct)
    {
        var linked = await db.Findings
            .Where(f => f.ProjectId == project.Id && f.YouTrackIssueId != null && f.State != FindingStates.Fixed)
            .ToListAsync(ct).ConfigureAwait(false);
        var count = 0;
        foreach (var finding in linked)
        {
            try
            {
                var issue = await youTrack.GetIssueAsync(finding.YouTrackIssueId!, ct).ConfigureAwait(false);
                if (issue?.State is not { } state || string.Equals(state, finding.YouTrackLastState, StringComparison.Ordinal))
                {
                    continue;
                }

                finding.YouTrackLastState = state;
                if (settings.StateMap.TryGetValue(state, out var target)
                    && target != finding.State
                    && FindingStates.Manual.Contains(target)
                    && target != FindingStates.AcceptedRisk)
                {
                    db.TriageEvents.Add(new TriageEvent
                    {
                        FindingId = finding.Id,
                        FromState = finding.State,
                        ToState = target,
                        Actor = Actor,
                        Reason = $"Set to '{state}' in YouTrack {finding.YouTrackIssueId}.",
                        At = clock.GetUtcNow(),
                    });
                    finding.State = target;
                    finding.StateReason = $"YouTrack {finding.YouTrackIssueId}: {state}";
                    finding.VexJustification = null;
                    finding.AcceptedRiskExpires = null;
                    count++;
                }

                await db.SaveChangesAsync(ct).ConfigureAwait(false);
            }
            catch (HttpRequestException ex)
            {
                errors.Add($"{finding.YouTrackIssueId}: {ex.Message}");
            }
        }

        return count;
    }

    private async Task<int> PushAsync(Project project, YouTrackOptions settings, List<string> errors, CancellationToken ct)
    {
        var changed = await db.Findings
            .Where(f => f.ProjectId == project.Id && f.YouTrackIssueId != null
                && (f.State == FindingStates.Fixed || f.State == FindingStates.Reopened)
                && (f.YouTrackPushedState == null || f.YouTrackPushedState != f.State))
            .ToListAsync(ct).ConfigureAwait(false);
        var count = 0;
        foreach (var finding in changed)
        {
            var (command, comment) = finding.State == FindingStates.Fixed
                ? (settings.FixedCommand, $"mrSecScan: no longer reported by {finding.Engine} on {project.DefaultBranch} (scan {finding.LastScanId}).")
                : (settings.ReopenedCommand, $"mrSecScan: reported again by {finding.Engine} on {project.DefaultBranch} (scan {finding.LastScanId}).");
            try
            {
                await youTrack.ApplyCommandAsync(finding.YouTrackIssueId!, command, comment, ct).ConfigureAwait(false);
                finding.YouTrackPushedState = finding.State;
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
                count++;
            }
            catch (HttpRequestException ex)
            {
                errors.Add($"{finding.YouTrackIssueId}: {ex.Message}");
            }
        }

        var pending = await db.Findings
            .Where(f => f.ProjectId == project.Id && f.YouTrackIssueId != null && (f.YouTrackPendingCommand != null || f.YouTrackPendingComment != null))
            .ToListAsync(ct).ConfigureAwait(false);
        foreach (var finding in pending)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(finding.YouTrackPendingCommand))
                {
                    await youTrack.ApplyCommandAsync(finding.YouTrackIssueId!, finding.YouTrackPendingCommand, finding.YouTrackPendingComment, ct).ConfigureAwait(false);
                }
                else
                {
                    await youTrack.AddCommentAsync(finding.YouTrackIssueId!, finding.YouTrackPendingComment!, ct).ConfigureAwait(false);
                }

                finding.YouTrackPendingCommand = null;
                finding.YouTrackPendingComment = null;
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
                count++;
            }
            catch (HttpRequestException ex)
            {
                errors.Add($"{finding.YouTrackIssueId}: {ex.Message}");
            }
        }

        return count;
    }

    private async Task<(int Created, int Linked)> CreateAsync(Project project, YouTrackOptions settings, List<string> errors, CancellationToken ct)
    {
        var severities = Severities.AtOrAbove(project.YouTrackMinSeverity).ToList();
        var candidates = await db.Findings
            .Where(f => f.ProjectId == project.Id && f.YouTrackIssueId == null && f.DuplicateOfId == null
                && FindingStates.Open.Contains(f.State) && severities.Contains(f.Severity))
            .ToListAsync(ct).ConfigureAwait(false);
        if (candidates.Count == 0)
        {
            return (0, 0);
        }

        string? projectId;
        try
        {
            projectId = await youTrack.GetProjectIdAsync(project.YouTrackProject!, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            errors.Add(ex.Message);
            return (0, 0);
        }

        if (projectId is null)
        {
            errors.Add($"YouTrack project '{project.YouTrackProject}' not found or not visible to the sync user.");
            return (0, 0);
        }

        int created = 0, linked = 0;
        foreach (var finding in candidates.OrderBy(f => Severities.Rank(f.Severity)).ThenBy(f => f.FirstSeen).Take(Math.Max(settings.MaxIssuesPerSync, 0)))
        {
            try
            {
                var existing = await youTrack.FindIssueByTextAsync(project.YouTrackProject!, finding.Fingerprint, ct).ConfigureAwait(false);
                if (existing is not null)
                {
                    finding.YouTrackIssueId = existing;
                    linked++;
                }
                else
                {
                    finding.YouTrackIssueId = await youTrack.CreateIssueAsync(projectId, Summary(finding), Description(finding, project, settings), ct).ConfigureAwait(false);
                    created++;
                    var command = string.Join(' ', new[] { settings.CreateCommand, settings.SeverityCommands.GetValueOrDefault(finding.Severity) }
                        .Where(c => !string.IsNullOrWhiteSpace(c)));
                    if (command.Length > 0)
                    {
                        await youTrack.ApplyCommandAsync(finding.YouTrackIssueId, command, null, ct).ConfigureAwait(false);
                    }
                }

                // Reopened findings already exist as "reopened" in YouTrack's eyes only after a push; mark current state as pushed.
                finding.YouTrackPushedState = finding.State == FindingStates.Reopened ? FindingStates.Reopened : null;
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
            }
            catch (HttpRequestException ex)
            {
                errors.Add($"{finding.Fingerprint[..12]}: {ex.Message}");
            }
        }

        return (created, linked);
    }

    internal static string Summary(Finding finding)
    {
        var summary = $"[mrSecScan] {finding.Severity}: {finding.Title}";
        return summary.Length > 250 ? summary[..249] + "…" : summary;
    }

    internal static string Description(Finding finding, Project project, YouTrackOptions settings)
    {
        var text = new StringBuilder();
        text.AppendLine(CultureInfo.InvariantCulture, $"**{finding.Title}**").AppendLine();
        text.AppendLine("| | |").AppendLine("|---|---|");
        text.AppendLine(CultureInfo.InvariantCulture, $"| Severity | {finding.Severity} |");
        text.AppendLine(CultureInfo.InvariantCulture, $"| Kind | {finding.Kind} |");
        text.AppendLine(CultureInfo.InvariantCulture, $"| Rule | `{finding.RuleId}` ({finding.Engine}) |");
        if (finding.Cwes.Count > 0)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"| CWE | {string.Join(", ", finding.Cwes.Select(c => $"[{c}](https://cwe.mitre.org/data/definitions/{c["CWE-".Length..]}.html)"))} |");
        }

        if (finding.Purl is not null)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"| Component | `{finding.Purl}` |");
        }

        text.AppendLine(CultureInfo.InvariantCulture, $"| Location | `{finding.Path}:{finding.Line}` |");
        text.AppendLine(CultureInfo.InvariantCulture, $"| Project | {project.Name} ({project.DefaultBranch}) |");
        text.AppendLine(CultureInfo.InvariantCulture, $"| First seen | {finding.FirstSeen:yyyy-MM-dd} |");
        if (!string.IsNullOrWhiteSpace(settings.ServerPublicUrl))
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"| mrSecScan | {settings.ServerPublicUrl.TrimEnd('/')}/api/findings/{finding.Id} |");
        }

        text.AppendLine();
        text.AppendLine("Triage here or in mrSecScan: setting this issue to a mapped state (for example Won't fix) updates the finding, and scans move the issue to Fixed or Reopened.");
        text.AppendLine();
        text.AppendLine(CultureInfo.InvariantCulture, $"mrSecScan fingerprint: {finding.Fingerprint}");
        return text.ToString();
    }
}
