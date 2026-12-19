using MrSecScan.Server.Data;

namespace MrSecScan.Server.Vex;

/// <summary>Everything a VEX writer needs, loaded once by <see cref="VexService"/>.</summary>
/// <param name="Project">The product the statements are about.</param>
/// <param name="ProductVersion">Commit of the latest default-branch scan, or null if there is none.</param>
/// <param name="Findings">Dependency-vulnerability findings with a purl.</param>
/// <param name="LastUpdated">Time of the latest triage event per finding id.</param>
/// <param name="Generated">Document timestamp.</param>
/// <param name="ToolVersion">mrSecScan server version.</param>
public sealed record VexInput(
    Project Project,
    string? ProductVersion,
    IReadOnlyList<Finding> Findings,
    IReadOnlyDictionary<Guid, DateTimeOffset> LastUpdated,
    DateTimeOffset Generated,
    string ToolVersion);

/// <summary>Package URL helpers (only what VEX output needs).</summary>
public static class Purls
{
    /// <summary>Splits <c>pkg:type/namespace/name@version?qualifiers</c> into a display name and version.</summary>
    public static (string Name, string? Version) NameAndVersion(string purl)
    {
        ArgumentNullException.ThrowIfNull(purl);
        var body = purl.StartsWith("pkg:", StringComparison.Ordinal) ? purl[4..] : purl;
        var cut = body.IndexOfAny(['?', '#']);
        if (cut >= 0)
        {
            body = body[..cut];
        }

        string? version = null;
        var at = body.LastIndexOf('@');
        if (at > 0)
        {
            version = Uri.UnescapeDataString(body[(at + 1)..]);
            body = body[..at];
        }

        var slash = body.IndexOf('/', StringComparison.Ordinal);
        var name = slash >= 0 ? body[(slash + 1)..] : body;
        return (Uri.UnescapeDataString(name), version);
    }
}
