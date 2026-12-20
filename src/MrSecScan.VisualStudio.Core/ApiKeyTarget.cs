namespace MrSecScan.VisualStudio.Core;

/// <summary>Name under which the API key for a server is kept in the Windows Credential Manager.</summary>
public static class ApiKeyTarget
{
    public const string EnvironmentVariable = "MRSECSCAN_API_KEY";

    /// <summary>One key per server origin (scheme, host and port), for example <c>mrSecScan:https://scan.example.com</c>.</summary>
    public static string For(string serverUrl)
    {
        if (!Uri.TryCreate((serverUrl ?? "").Trim(), UriKind.Absolute, out var uri))
        {
            throw new ArgumentException("The server URL is not a valid absolute URL.", nameof(serverUrl));
        }

        return "mrSecScan:" + uri.GetLeftPart(UriPartial.Authority).ToLowerInvariant();
    }
}
