using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace MrSecScan.Server.Notifications;

/// <summary>An event sent to a webhook, and the source of an email or a digest line.</summary>
/// <param name="Event">For example <c>accepted_risk.expiring</c> or <c>accepted_risk.expired</c>.</param>
/// <param name="Text">One-line human-readable summary (used by chat tools and email).</param>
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

/// <summary>Posts notification events to a webhook in the Slack JSON format or as a Teams MessageCard.</summary>
public sealed class WebhookNotifier(HttpClient http, IOptionsMonitor<NotificationOptions> options)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public bool IsConfigured => options.CurrentValue.WebhookConfigured;

    /// <summary>Sends the event to the global webhook. Does nothing when no webhook is configured. Throws on failure.</summary>
    public Task SendAsync(NotificationEvent notification, CancellationToken ct) =>
        SendAsync(notification, options.CurrentValue.WebhookUrl, options.CurrentValue.WebhookFormat, ct);

    /// <summary>Sends the event to one webhook URL. A blank URL does nothing.</summary>
    public async Task SendAsync(NotificationEvent notification, string? url, string? format, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(notification);
        if (string.IsNullOrWhiteSpace(url))
        {
            return;
        }

        var settings = options.CurrentValue;
        var uri = new Uri(url);
        if (uri.Scheme != Uri.UriSchemeHttps && !settings.AllowHttp)
        {
            throw new InvalidOperationException("The notification webhook must use https (set AllowHttp only on a private network).");
        }

        var payloadFormat = string.IsNullOrWhiteSpace(format) ? settings.WebhookFormat : format;
        if (!WebhookFormats.IsKnown(payloadFormat))
        {
            throw new InvalidOperationException("Webhook format must be slack or teams.");
        }

        using var response = payloadFormat == WebhookFormats.Teams
            ? await http.PostAsJsonAsync(uri, TeamsCard(notification), Json, ct).ConfigureAwait(false)
            : await http.PostAsJsonAsync(uri, notification, Json, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"Webhook returned {(int)response.StatusCode}.");
        }
    }

    /// <summary>MessageCard accepted by Teams Workflows webhooks. Interactive buttons are not used.</summary>
    internal static TeamsMessageCard TeamsCard(NotificationEvent notification) => new()
    {
        Summary = notification.Text,
        Text = notification.Text,
    };
}

/// <summary>Teams MessageCard. The serializer must emit <c>@type</c> and <c>@context</c>.</summary>
internal sealed class TeamsMessageCard
{
    [JsonPropertyName("@type")]
    public string Type { get; init; } = "MessageCard";

    [JsonPropertyName("@context")]
    public string Context { get; init; } = "https://schema.org/extensions";

    public string ThemeColor { get; init; } = "0076D7";

    public string Title { get; init; } = "mrSecScan";

    public required string Summary { get; init; }

    public required string Text { get; init; }
}
