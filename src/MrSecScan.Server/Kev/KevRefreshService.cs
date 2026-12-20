using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Core.Model;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Kev;

/// <summary>Settings for the CISA KEV refresh job. Section <c>MrSecScan:Kev</c>.</summary>
public sealed class KevOptions
{
    public const string Section = "MrSecScan:Kev";

    public const string DefaultFeedUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    /// <summary>How often the background job refreshes the catalogue. 0 turns the job off.</summary>
    public int RefreshIntervalHours { get; set; } = 24;

    /// <summary>CISA JSON feed. Used when <see cref="SourceFile"/> is empty.</summary>
    public string FeedUrl { get; set; } = DefaultFeedUrl;

    /// <summary>
    /// Local KEV JSON file, for air-gapped servers. When set, the job reads this file and does not call the network.
    /// </summary>
    public string? SourceFile { get; set; }
}

public sealed record KevRefreshResult(int Entries, int Flagged, DateTimeOffset FetchedAt, string Source, string? Error);

public sealed record KevStatus(int Entries, DateTimeOffset? FetchedAt, string? Source);

/// <summary>
/// Downloads or reads the CISA Known Exploited Vulnerabilities catalogue (CC0) and flags stored
/// dependency findings whose CVE is on the list. A newly listed CVE raises that finding's severity one band,
/// matching the CLI <c>--kev</c> behaviour. Findings already flagged are left unchanged.
/// </summary>
public sealed class KevRefreshService(AppDbContext db, HttpClient http, IOptionsMonitor<KevOptions> options, TimeProvider clock)
{
    public async Task<KevStatus> StatusAsync(CancellationToken cancellationToken)
    {
        var state = await db.KevCatalogStates.AsNoTracking().FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        var count = await db.KevEntries.CountAsync(cancellationToken).ConfigureAwait(false);
        return new KevStatus(count, state?.FetchedAt, state?.Source);
    }

    public async Task<KevRefreshResult> RunAsync(CancellationToken cancellationToken)
    {
        var settings = options.CurrentValue;
        var source = string.IsNullOrWhiteSpace(settings.SourceFile) ? settings.FeedUrl : settings.SourceFile;
        string json;
        try
        {
            json = await ReadCatalogAsync(settings, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or TaskCanceledException or UnauthorizedAccessException)
        {
            return new KevRefreshResult(0, 0, clock.GetUtcNow(), source ?? "", ex.Message);
        }

        HashSet<string> cves;
        try
        {
            cves = Parse(json);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return new KevRefreshResult(0, 0, clock.GetUtcNow(), source ?? "", $"KEV catalogue is not valid JSON: {ex.Message}");
        }

        if (cves.Count == 0)
        {
            return new KevRefreshResult(0, 0, clock.GetUtcNow(), source ?? "", "KEV catalogue contained no CVE ids; the previous catalogue was kept.");
        }

        var now = clock.GetUtcNow();
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await db.KevEntries.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        db.KevEntries.AddRange(cves.Select(cve => new KevEntry { CveId = cve }));
        var state = await db.KevCatalogStates.FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (state is null)
        {
            state = new KevCatalogState { Id = 1, Source = source ?? "" };
            db.KevCatalogStates.Add(state);
        }

        state.FetchedAt = now;
        state.Source = source ?? "";
        state.EntryCount = cves.Count;
        var flagged = await ApplyAsync(cves, cancellationToken).ConfigureAwait(false);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return new KevRefreshResult(cves.Count, flagged, now, state.Source, null);
    }

    /// <summary>CVE ids currently stored, for ingestion.</summary>
    public async Task<HashSet<string>> LoadAsync(CancellationToken cancellationToken)
    {
        var ids = await db.KevEntries.AsNoTracking().Select(e => e.CveId).ToListAsync(cancellationToken).ConfigureAwait(false);
        return new HashSet<string>(ids, StringComparer.OrdinalIgnoreCase);
    }

    internal static HashSet<string> Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        var cves = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in document.RootElement.GetProperty("vulnerabilities").EnumerateArray())
        {
            if (entry.TryGetProperty("cveID", out var id) && id.GetString() is { Length: > 0 } cve)
            {
                cves.Add(cve);
            }
        }

        return cves;
    }

    internal static bool Matches(string ruleId, IEnumerable<string> aliases, HashSet<string> kev) =>
        kev.Contains(ruleId) || aliases.Any(kev.Contains);

    internal static string RaiseIfNeeded(string severity, bool alreadyFlagged, bool exploited)
    {
        if (!exploited || alreadyFlagged || !SeverityExtensions.TryParse(severity, out var parsed))
        {
            return severity;
        }

        return parsed.Raise().ToWireName();
    }

    private async Task<int> ApplyAsync(HashSet<string> kev, CancellationToken cancellationToken)
    {
        var findings = await db.Findings
            .Where(f => f.Kind == "dependency_vuln" && !f.KnownExploited)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        var flagged = 0;
        foreach (var finding in findings)
        {
            if (!Matches(finding.RuleId, finding.Aliases, kev))
            {
                continue;
            }

            finding.Severity = RaiseIfNeeded(finding.Severity, alreadyFlagged: false, exploited: true);
            finding.KnownExploited = true;
            flagged++;
        }

        return flagged;
    }

    private async Task<string> ReadCatalogAsync(KevOptions settings, CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(settings.SourceFile))
        {
            return await File.ReadAllTextAsync(settings.SourceFile, cancellationToken).ConfigureAwait(false);
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, settings.FeedUrl);
        request.Headers.UserAgent.ParseAdd("mrSecScan/0.1");
        using var response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
    }
}
