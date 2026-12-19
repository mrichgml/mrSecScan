using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace MrSecScan.Server.Notifications;

/// <summary>Settings for outgoing notifications. Section <c>MrSecScan:Notifications</c>.</summary>
public sealed class NotificationOptions
{
    public const string Section = "MrSecScan:Notifications";

    /// <summary>
    /// URL that receives a JSON POST for each event. The body has a <c>text</c> field, so Slack and Mattermost
    /// incoming webhooks can take it directly. Empty turns notifications off.
    /// </summary>
    public string? WebhookUrl { get; set; }

    /// <summary>Allow a plain http webhook (private networks only).</summary>
    public bool AllowHttp { get; set; }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(WebhookUrl);
}

/// <summary>An event sent to the webhook.</summary>
/// <param name="Event">For example <c>accepted_risk.expiring</c> or <c>accepted_risk.expired</c>.</param>
/// <param name="Text">One-line human-readable summary (used by chat tools).</param>
public sealed record NotificationEvent(
    string Event,
    string Text,
    string Project,
    Guid FindingId,
    string Title,
    string Severity,
    string Path,
    int Line,
    DateOnly? Expires,
    string? YouTrackIssueId);

/// <summary>Posts <see cref="NotificationEvent"/>s to the configured webhook.</summary>
public sealed class WebhookNotifier(HttpClient http, IOptionsMonitor<NotificationOptions> options)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public bool IsConfigured => options.CurrentValue.IsConfigured;

    /// <summary>Sends the event. Does nothing when no webhook is configured. Throws on failure.</summary>
    public async Task SendAsync(NotificationEvent notification, CancellationToken ct)
    {
        var settings = options.CurrentValue;
        if (!settings.IsConfigured)
        {
            return;
        }

        var uri = new Uri(settings.WebhookUrl!);
        if (uri.Scheme != Uri.UriSchemeHttps && !settings.AllowHttp)
        {
            throw new InvalidOperationException("The notification webhook must use https (set AllowHttp only on a private network).");
        }

        using var response = await http.PostAsJsonAsync(uri, notification, Json, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"Webhook returned {(int)response.StatusCode}.");
        }
    }
}
