using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Notifications;

/// <summary>
/// Sends a notification to the configured channels: the global webhook, a project's own webhook for finding events,
/// and SMTP email. When the daily digest is on, accepted-risk events are stored and sent later as one message.
/// </summary>
public sealed class NotificationDispatcher(
    AppDbContext db,
    WebhookNotifier webhooks,
    IEmailSender email,
    IOptionsMonitor<NotificationOptions> options,
    TimeProvider clock)
{
    public async Task SendAsync(NotificationEvent notification, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(notification);
        var settings = options.CurrentValue;
        if (settings.Digest && IsFindingEvent(notification.Event))
        {
            db.NotificationDigestItems.Add(new NotificationDigestItem
            {
                CreatedAt = clock.GetUtcNow(),
                Event = notification.Event,
                Text = Truncate(notification.Text, 2000),
                Project = Truncate(notification.Project, 200),
                FindingId = notification.FindingId,
                Title = Truncate(notification.Title, 500),
                Severity = Truncate(notification.Severity, 16),
                Path = Truncate(notification.Path, 1000),
                Line = notification.Line,
                Expires = notification.Expires,
                YouTrackIssueId = Truncate(notification.YouTrackIssueId, 64),
            });
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return;
        }

        await DeliverAsync(notification, ct).ConfigureAwait(false);
    }

    /// <summary>Sends queued finding notifications as one digest, then clears the queue. Does nothing when the queue is empty.</summary>
    public async Task<int> SendDigestAsync(CancellationToken ct)
    {
        var items = await db.NotificationDigestItems.OrderBy(i => i.CreatedAt).ThenBy(i => i.Id).ToListAsync(ct).ConfigureAwait(false);
        if (items.Count == 0)
        {
            await MarkDigestSentAsync(save: true, ct).ConfigureAwait(false);
            return 0;
        }

        var lines = items.Select(i => i.Text).ToList();
        var text = $"[mrSecScan] Daily digest: {items.Count} finding notification{(items.Count == 1 ? "" : "s")}."
            + Environment.NewLine + string.Join(Environment.NewLine, lines);
        var digest = new NotificationEvent("digest.daily", text, "", Guid.Empty, "Daily digest", "info", "", 0, null, null);

        // Project webhooks get only that project's lines. The global webhook and email get the whole digest.
        foreach (var group in items.GroupBy(i => i.Project, StringComparer.Ordinal))
        {
            var project = await db.Projects.FirstOrDefaultAsync(p => p.Name == group.Key, ct).ConfigureAwait(false);
            if (project?.NotificationWebhookUrl is { Length: > 0 } url)
            {
                var projectText = $"[mrSecScan] {group.Key} digest: {group.Count()} finding notification{(group.Count() == 1 ? "" : "s")}."
                    + Environment.NewLine + string.Join(Environment.NewLine, group.Select(i => i.Text));
                var projectDigest = digest with { Text = projectText, Project = group.Key };
                await webhooks.SendAsync(projectDigest, url, project.NotificationWebhookFormat, ct).ConfigureAwait(false);
            }
        }

        await webhooks.SendAsync(digest, ct).ConfigureAwait(false);
        await SendEmailAsync(digest, ct).ConfigureAwait(false);

        db.NotificationDigestItems.RemoveRange(items);
        await MarkDigestSentAsync(save: false, ct).ConfigureAwait(false);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return items.Count;
    }

    /// <summary>True when the digest is on, the UTC hour has been reached, and today's digest has not been sent.</summary>
    public async Task<bool> DigestDueAsync(CancellationToken ct)
    {
        var settings = options.CurrentValue;
        if (!settings.Digest)
        {
            return false;
        }

        var now = clock.GetUtcNow().UtcDateTime;
        if (now.Hour < Math.Clamp(settings.DigestHourUtc, 0, 23))
        {
            return false;
        }

        var today = DateOnly.FromDateTime(now);
        var state = await db.NotificationDigestStates.FindAsync([1], ct).ConfigureAwait(false);
        return state?.LastSentOn != today;
    }

    private async Task DeliverAsync(NotificationEvent notification, CancellationToken ct)
    {
        if (IsFindingEvent(notification.Event))
        {
            var project = await db.Projects.FirstOrDefaultAsync(p => p.Name == notification.Project, ct).ConfigureAwait(false);
            if (project?.NotificationWebhookUrl is { Length: > 0 } url)
            {
                await webhooks.SendAsync(notification, url, project.NotificationWebhookFormat, ct).ConfigureAwait(false);
            }
            else
            {
                await webhooks.SendAsync(notification, ct).ConfigureAwait(false);
            }
        }
        else
        {
            await webhooks.SendAsync(notification, ct).ConfigureAwait(false);
        }

        await SendEmailAsync(notification, ct).ConfigureAwait(false);
    }

    private async Task SendEmailAsync(NotificationEvent notification, CancellationToken ct)
    {
        if (!options.CurrentValue.Smtp.IsConfigured)
        {
            return;
        }

        try
        {
            await email.SendAsync("mrSecScan: " + notification.Event, notification.Text, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new InvalidOperationException("Notification email failed: " + ex.Message, ex);
        }
    }

    private async Task MarkDigestSentAsync(bool save, CancellationToken ct)
    {
        var today = DateOnly.FromDateTime(clock.GetUtcNow().UtcDateTime);
        var state = await db.NotificationDigestStates.FindAsync([1], ct).ConfigureAwait(false);
        if (state is null)
        {
            db.NotificationDigestStates.Add(new NotificationDigestState { Id = 1, LastSentOn = today });
        }
        else
        {
            state.LastSentOn = today;
        }

        if (save)
        {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }
    }

    private static bool IsFindingEvent(string eventName) =>
        eventName.StartsWith("accepted_risk.", StringComparison.Ordinal);

    private static string Truncate(string? value, int max) =>
        value is null ? string.Empty : value.Length <= max ? value : value[..max];
}
