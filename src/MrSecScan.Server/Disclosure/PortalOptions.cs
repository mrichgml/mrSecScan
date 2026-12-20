namespace MrSecScan.Server.Disclosure;

/// <summary>Public portal and disclosure settings. Section <c>MrSecScan:Portal</c>.</summary>
public sealed class PortalOptions
{
    public const string Section = "MrSecScan:Portal";

    /// <summary>Turn the public pages and security.txt on or off.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Organisation name shown on the pages.</summary>
    public string OrganisationName { get; set; } = "Our organisation";

    /// <summary>
    /// The portal's public https base URL, for example https://security.example.com. Used for absolute links in
    /// security.txt (Contact, Policy, Canonical). Without it, security.txt is not served.
    /// </summary>
    public string? PublicUrl { get; set; }

    /// <summary>Optional extra contact for security.txt, for example mailto:security@example.com.</summary>
    public string? ContactEmail { get; set; }

    /// <summary>Optional https URL of an OpenPGP key for encrypted reports (security.txt Encryption).</summary>
    public string? EncryptionKeyUrl { get; set; }

    /// <summary>Days to the security.txt Expires date, counted from now. RFC 9116 advises less than a year.</summary>
    public int SecurityTxtExpiresDays { get; set; } = 180;

    public string PreferredLanguages { get; set; } = "en";

    /// <summary>Working days within which a report is acknowledged, stated in the policy.</summary>
    public int AcknowledgeWithinDays { get; set; } = 5;

    /// <summary>Default embargo before public disclosure, stated in the policy.</summary>
    public int DisclosureDeadlineDays { get; set; } = 90;

    /// <summary>Most reports accepted per client address per hour.</summary>
    public int ReportsPerHourPerAddress { get; set; } = 5;

    /// <summary>
    /// IP addresses of reverse proxies whose X-Forwarded-For header is trusted, so the rate limit counts the real
    /// client address. Leave empty when the server is reached directly.
    /// </summary>
    public IList<string> TrustedProxies { get; } = [];
}
