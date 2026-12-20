using MrSecScan.Engines.Sca;

namespace MrSecScan.Cli;

/// <summary><c>mrsecscan download-db</c>: fetch OSV ecosystem databases and the CISA KEV catalogue.</summary>
internal static class DownloadDbCommand
{
    public static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, HttpClient http, CancellationToken cancellationToken)
    {
        string? folder = null;
        var ecosystems = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            string? Next() => i + 1 < args.Length ? args[++i] : null;
            switch (arg)
            {
                case "-o" or "--output":
                    folder = Next();
                    break;
                case "--ecosystems":
                    ecosystems.AddRange((Next() ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                default:
                    await error.WriteLineAsync($"Unexpected argument '{arg}'.").ConfigureAwait(false);
                    return CliApp.ExitUsage;
            }
        }

        if (string.IsNullOrWhiteSpace(folder) || ecosystems.Count == 0)
        {
            await error.WriteLineAsync("download-db needs --ecosystems <a,b> and --output <folder>.").ConfigureAwait(false);
            return CliApp.ExitUsage;
        }

        try
        {
            await new OfflineDatabaseDownloader(http).DownloadAsync(Path.GetFullPath(folder), ecosystems, output, cancellationToken).ConfigureAwait(false);
            return CliApp.ExitOk;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or ArgumentException or UnauthorizedAccessException or System.Text.Json.JsonException or KeyNotFoundException)
        {
            await error.WriteLineAsync($"Could not download the offline database: {ex.Message}").ConfigureAwait(false);
            return CliApp.ExitUploadFailed;
        }
    }
}
