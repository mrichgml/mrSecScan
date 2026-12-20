using System.Net.Http.Headers;

namespace MrSecScan.Engines.Sca;

/// <summary>Downloads OSV ecosystem databases and the CISA KEV catalogue into an offline folder.</summary>
public sealed class OfflineDatabaseDownloader(HttpClient http)
{
    public async Task DownloadAsync(
        string folder,
        IReadOnlyList<string> ecosystems,
        TextWriter output,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        ArgumentNullException.ThrowIfNull(ecosystems);
        ArgumentNullException.ThrowIfNull(output);
        if (ecosystems.Count == 0)
        {
            throw new ArgumentException("Choose at least one ecosystem.", nameof(ecosystems));
        }

        foreach (var ecosystem in ecosystems)
        {
            if (!OfflineDatabase.IsSafeEcosystem(ecosystem))
            {
                throw new ArgumentException($"Invalid ecosystem name '{ecosystem}'.", nameof(ecosystems));
            }
        }

        Directory.CreateDirectory(folder);
        foreach (var ecosystem in ecosystems.Distinct(StringComparer.Ordinal))
        {
            var destination = OfflineDatabase.EcosystemZipPath(folder, ecosystem);
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            await output.WriteLineAsync($"Downloading OSV {ecosystem}…").ConfigureAwait(false);
            await DownloadFileAsync(OfflineDatabase.DatabaseUrl(ecosystem), destination, cancellationToken).ConfigureAwait(false);
            OfflineDatabase.EnsureZip(destination);
        }

        await output.WriteLineAsync("Downloading CISA KEV…").ConfigureAwait(false);
        var kevPath = OfflineDatabase.KevPath(folder);
        await DownloadFileAsync(OfflineDatabase.KevFeedUrl, kevPath, cancellationToken).ConfigureAwait(false);
        _ = KevCatalog.Load(kevPath);

        var present = OfflineDatabase.Ecosystems(folder);
        await OfflineDatabase.WriteManifestAsync(folder, present, DateTimeOffset.UtcNow, cancellationToken).ConfigureAwait(false);
        await output.WriteLineAsync($"Offline database written to {Path.GetFullPath(folder)} ({string.Join(", ", present)}).").ConfigureAwait(false);
    }

    private async Task DownloadFileAsync(string url, string destination, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.UserAgent.Add(new ProductInfoHeaderValue("mrSecScan", "0.1"));
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength is > OfflineDatabase.MaxDownloadBytes)
        {
            throw new InvalidDataException($"{url} is larger than {OfflineDatabase.MaxDownloadBytes} bytes.");
        }

        var partial = destination + ".partial";
        try
        {
            await using (var input = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false))
            await using (var output = new FileStream(partial, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                var buffer = new byte[81920];
                long total = 0;
                int read;
                while ((read = await input.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                {
                    total += read;
                    if (total > OfflineDatabase.MaxDownloadBytes)
                    {
                        throw new InvalidDataException($"{url} is larger than {OfflineDatabase.MaxDownloadBytes} bytes.");
                    }

                    await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                }
            }

            File.Move(partial, destination, overwrite: true);
        }
        catch
        {
            if (File.Exists(partial))
            {
                File.Delete(partial);
            }

            throw;
        }
    }
}
