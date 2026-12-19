namespace MrSecScan.Server.Integrations.YouTrack;

/// <summary>Configuration section <c>MrSecScan:YouTrack</c>. Sync is off unless BaseUrl and Token are set.</summary>
public sealed class YouTrackOptions
{
    public const string Section = "MrSecScan:YouTrack";

    /// <summary>YouTrack base URL, e.g. https://example.youtrack.cloud/ (https required unless AllowHttp).</summary>
    public string? BaseUrl { get; set; }

    /// <summary>Permanent token of the YouTrack user the sync acts as. Keep it in a secret, not in appsettings.</summary>
    public string? Token { get; set; }

    public bool AllowHttp { get; set; }

    /// <summary>Minutes between background syncs; 0 turns the background sync off (POST .../youtrack/sync still works).</summary>
    public int SyncIntervalMinutes { get; set; } = 15;

    /// <summary>At most this many issues are created per project per sync, so a first sync cannot flood YouTrack.</summary>
    public int MaxIssuesPerSync { get; set; } = 50;

    /// <summary>Public URL of this server, used for links in issue descriptions (optional).</summary>
    public string? ServerPublicUrl { get; set; }

    /// <summary>Optional YouTrack command applied to new issues, e.g. "Type Security Problem tag mrsecscan".</summary>
    public string? CreateCommand { get; set; }

    /// <summary>Optional per-severity commands for new issues, e.g. critical: "Priority Show-stopper".</summary>
    public Dictionary<string, string> SeverityCommands { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Command applied when a scan marks the finding fixed.</summary>
    public string FixedCommand { get; set; } = "State Fixed";

    /// <summary>Command applied when a scan reopens the finding.</summary>
    public string ReopenedCommand { get; set; } = "State Reopened";

    /// <summary>Name of the YouTrack state field.</summary>
    public string StateField { get; set; } = "State";

    /// <summary>
    /// YouTrack state name to mrSecScan triage state. Only listed states change the finding.
    /// accepted_risk is not allowed here because it needs an expiry date.
    /// </summary>
    public Dictionary<string, string> StateMap { get; set; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Open"] = "confirmed",
        ["In Progress"] = "confirmed",
        ["Won't fix"] = "wont_fix",
        ["Can't Reproduce"] = "false_positive",
        ["Obsolete"] = "false_positive",
    };

    public bool IsConfigured => !string.IsNullOrWhiteSpace(BaseUrl) && !string.IsNullOrWhiteSpace(Token);
}
