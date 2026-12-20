using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MrSecScan.Engines.Sca;

/// <summary>
/// Layout of an OSV-Scanner offline database folder, plus the CISA KEV catalogue mrSecScan stores beside it.
/// OSV-Scanner 2.8.0 reads <c>{folder}/osv-scalibr/{ecosystem}/all.zip</c> when
/// <c>OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY</c> is set to <c>{folder}</c>.
/// </summary>
public static partial class OfflineDatabase
{
    public const string CacheEnvironmentVariable = "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY";
    public const string KevFileName = "kev.json";
    public const string ManifestFileName = "mrsecscan-offline.json";
    public const string OsvDatabaseBaseUrl = "https://osv-vulnerabilities.storage.googleapis.com";
    public const string KevFeedUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    /// <summary>Largest single download accepted (OSV ecosystem zips and the KEV feed).</summary>
    public const long MaxDownloadBytes = 1024L * 1024 * 1024;

    public static string EcosystemZipPath(string folder, string ecosystem) =>
        Path.Combine(folder, "osv-scalibr", ecosystem, "all.zip");

    public static string KevPath(string folder) => Path.Combine(folder, KevFileName);

    /// <summary>Ecosystem names present under <c>osv-scalibr</c>, or an empty list when the folder is missing.</summary>
    public static IReadOnlyList<string> Ecosystems(string folder)
    {
        var root = Path.Combine(folder, "osv-scalibr");
        if (!Directory.Exists(root))
        {
            return [];
        }

        return Directory.GetDirectories(root)
            .Where(dir => File.Exists(Path.Combine(dir, "all.zip")))
            .Select(Path.GetFileName)
            .Where(name => !string.IsNullOrEmpty(name))
            .Cast<string>()
            .Order(StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Throws when <paramref name="folder"/> is not a usable offline database.</summary>
    public static void EnsureReady(string folder)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        if (!Directory.Exists(folder))
        {
            throw new DirectoryNotFoundException($"Offline database folder not found: {folder}");
        }

        if (Ecosystems(folder).Count == 0)
        {
            throw new InvalidDataException(
                $"No OSV databases in {folder}. Expected {Path.Combine("osv-scalibr", "<ecosystem>", "all.zip")}. Run 'mrsecscan download-db'.");
        }
    }

    public static bool IsSafeEcosystem(string ecosystem) =>
        !string.IsNullOrWhiteSpace(ecosystem)
        && ecosystem.Length <= 80
        && !ecosystem.Contains("..", StringComparison.Ordinal)
        && EcosystemName().IsMatch(ecosystem);

    public static string DatabaseUrl(string ecosystem) =>
        $"{OsvDatabaseBaseUrl}/{Uri.EscapeDataString(ecosystem)}/all.zip";

    /// <summary>Checks that a file is a non-empty zip whose entries are advisory JSON files.</summary>
    public static void EnsureZip(string path)
    {
        using var zip = ZipFile.OpenRead(path);
        if (zip.Entries.Count == 0 || zip.Entries.All(e => !e.FullName.EndsWith(".json", StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidDataException($"{path} is not an OSV database zip.");
        }
    }

    private static readonly JsonSerializerOptions ManifestJson = new() { WriteIndented = true };

    public static async Task WriteManifestAsync(string folder, IReadOnlyList<string> ecosystems, DateTimeOffset downloadedAt, CancellationToken cancellationToken)
    {
        var payload = new Dictionary<string, object?>
        {
            ["downloadedAt"] = downloadedAt.UtcDateTime.ToString("O"),
            ["ecosystems"] = ecosystems,
            ["kev"] = File.Exists(KevPath(folder)),
            ["osvDatabase"] = OsvDatabaseBaseUrl,
            ["kevFeed"] = KevFeedUrl,
        };
        var json = JsonSerializer.Serialize(payload, ManifestJson);
        await File.WriteAllTextAsync(Path.Combine(folder, ManifestFileName), json + Environment.NewLine, cancellationToken).ConfigureAwait(false);
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9 ._+-]*$", RegexOptions.CultureInvariant)]
    private static partial Regex EcosystemName();
}
