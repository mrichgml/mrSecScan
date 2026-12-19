using System.Text.Json;

namespace MrSecScan.Engines.Sca;

/// <summary>
/// CISA Known Exploited Vulnerabilities catalogue (CC0). Load the JSON feed from
/// https://www.cisa.gov/known-exploited-vulnerabilities-catalog. A CVE in this list drives the CRA
/// "actively exploited" reporting prompts and raises severity.
/// </summary>
public sealed class KevCatalog
{
    private readonly HashSet<string> _cves;

    private KevCatalog(HashSet<string> cves) => _cves = cves;

    public static KevCatalog Empty { get; } = new([]);

    public int Count => _cves.Count;

    public bool Contains(IEnumerable<string> identifiers) => identifiers.Any(_cves.Contains);

    public static KevCatalog Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        var cves = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in document.RootElement.GetProperty("vulnerabilities").EnumerateArray())
        {
            if (entry.TryGetProperty("cveID", out var id) && id.GetString() is { } cve)
            {
                cves.Add(cve);
            }
        }

        return new KevCatalog(cves);
    }

    public static KevCatalog Load(string path) => Parse(File.ReadAllText(path));
}
