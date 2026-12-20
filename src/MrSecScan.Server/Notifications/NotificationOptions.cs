namespace MrSecScan.Server.Notifications;

/// <summary>Settings for outgoing notifications. Section <c>MrSecScan:Notifications</c>. Every channel is off until it is configured.</summary>
public sealed class NotificationOptions
{
    public const string Section = "MrSecScan:Notifications";

    /// <summary>
    /// URL that receives a JSON POST for each event. Empty turns the global webhook off.
    /// </summary>
    public string? WebhookUrl { get; set; }

    /// <summary><c>slack</c> (the default JSON body, which Slack and Mattermost accept) or <c>teams</c> (a MessageCard).</summary>
    public string WebhookFormat { get; set; } = WebhookFormats.Slack;

    /// <summary>Allow a plain http webhook (private networks only).</summary>
    public bool AllowHttp { get; set; }

    /// <summary>
    /// When true, accepted-risk warnings and expiries are held and sent once a day instead of one message per finding.
    /// Reporting-clock and portal alerts stay immediate.
    /// </summary>
    public bool Digest { get; set; }

    /// <summary>UTC hour at which the daily digest is sent. Ignored when <see cref="Digest"/> is false.</summary>
    public int DigestHourUtc { get; set; } = 8;

    /// <summary>How often the digest job checks whether the daily send is due. 0 turns the background job off.</summary>
    public int DigestCheckIntervalMinutes { get; set; } = 60;

    public SmtpOptions Smtp { get; set; } = new();

    public bool WebhookConfigured => !string.IsNullOrWhiteSpace(WebhookUrl);

    public bool AnyChannelConfigured => WebhookConfigured || Smtp.IsConfigured;
}

/// <summary>SMTP settings. Empty host, from address or recipients leaves email off.</summary>
public sealed class SmtpOptions
{
    public string? Host { get; set; }

    public int Port { get; set; } = 587;

    public string? Username { get; set; }

    public string? Password { get; set; }

    public string? From { get; set; }

    /// <summary>Recipient addresses.</summary>
    public string[] To { get; set; } = [];

    /// <summary>Use STARTTLS. Turn off only for a mail relay on a private network.</summary>
    public bool StartTls { get; set; } = true;

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(Host)
        && !string.IsNullOrWhiteSpace(From)
        && To.Any(address => !string.IsNullOrWhiteSpace(address));
}

/// <summary>Webhook payload formats.</summary>
public static class WebhookFormats
{
    public const string Slack = "slack";

    public const string Teams = "teams";

    public static bool IsKnown(string? format) =>
        format is Slack or Teams;
}
