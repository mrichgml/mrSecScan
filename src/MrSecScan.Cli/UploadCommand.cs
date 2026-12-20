using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using MrSecScan.Core.Model;
using MrSecScan.Core.Reporting;
using MrSecScan.Core.Sarif;

namespace MrSecScan.Cli;

/// <summary>
/// <c>mrsecscan upload</c>: sends a SARIF file (and optional SBOM) to an mrSecScan server.
/// The API key is read from the MRSECSCAN_API_KEY environment variable, never from the command line,
/// so it does not end up in shell history or CI logs.
/// </summary>
internal static class UploadCommand
{
    public const string ApiKeyVariable = "MRSECSCAN_API_KEY";

    private sealed record UploadBody(string Project, string Branch, string? Commit, string Sarif, string? Sbom);

    private sealed record UploadSummary(
        Guid ScanId,
        Guid ProjectId,
        int Total,
        int New,
        int Fixed,
        int Reopened,
        Dictionary<string, int> OpenBySeverity,
        Dictionary<string, int>? NewBySeverity,
        List<string>? NewFingerprints);

    public static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, HttpClient http, string? apiKey, CancellationToken cancellationToken)
    {
        string? sarifFile = null, server = null, project = null, branch = null, commit = null, sbomFile = null;
        var allowHttp = false;
        var teamCity = false;
        Severity? failOnNew = null;
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            string? Next() => i + 1 < args.Length ? args[++i] : null;
            switch (arg)
            {
                case "--server":
                    server = Next();
                    break;
                case "--project":
                    project = Next();
                    break;
                case "--branch":
                    branch = Next();
                    break;
                case "--commit":
                    commit = Next();
                    break;
                case "--sbom":
                    sbomFile = Next();
                    break;
                case "--allow-http":
                    allowHttp = true;
                    break;
                case "--teamcity":
                    teamCity = true;
                    break;
                case "--no-teamcity":
                    teamCity = false;
                    break;
                case "--fail-on-new":
                    if (!SeverityExtensions.TryParse(Next(), out var threshold))
                    {
                        await error.WriteLineAsync("--fail-on-new needs one of: critical, high, medium, low, info.").ConfigureAwait(false);
                        return CliApp.ExitUsage;
                    }

                    failOnNew = threshold;
                    break;
                default:
                    if (arg.StartsWith('-') || sarifFile is not null)
                    {
                        await error.WriteLineAsync($"Unexpected argument '{arg}'.").ConfigureAwait(false);
                        return CliApp.ExitUsage;
                    }

                    sarifFile = arg;
                    break;
            }
        }

        if (sarifFile is null || string.IsNullOrWhiteSpace(server) || string.IsNullOrWhiteSpace(project) || string.IsNullOrWhiteSpace(branch))
        {
            await error.WriteLineAsync("upload needs: <sarif-file> --server <url> --project <name> --branch <name>.").ConfigureAwait(false);
            return CliApp.ExitUsage;
        }

        if (string.IsNullOrEmpty(apiKey))
        {
            await error.WriteLineAsync($"Set the {ApiKeyVariable} environment variable to an API key for the server.").ConfigureAwait(false);
            return CliApp.ExitUsage;
        }

        if (!Uri.TryCreate(server, UriKind.Absolute, out var baseUri) || (baseUri.Scheme != Uri.UriSchemeHttps && !(baseUri.Scheme == Uri.UriSchemeHttp && (baseUri.IsLoopback || allowHttp))))
        {
            await error.WriteLineAsync("--server must be an https:// URL, so the API key is never sent in clear text. Plain http is allowed for localhost, or with --allow-http on a private network such as a Docker Compose network.").ConfigureAwait(false);
            return CliApp.ExitUsage;
        }

        string sarif;
        string? sbom = null;
        try
        {
            sarif = await File.ReadAllTextAsync(sarifFile, cancellationToken).ConfigureAwait(false);
            if (sbomFile is not null)
            {
                sbom = await File.ReadAllTextAsync(sbomFile, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await error.WriteLineAsync($"Could not read input: {ex.Message}").ConfigureAwait(false);
            return CliApp.ExitUsage;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(baseUri, "api/scans"))
        {
            Content = JsonContent.Create(new UploadBody(project, branch, commit, sarif, sbom)),
        };
        request.Headers.Add("X-Api-Key", apiKey);

        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            await error.WriteLineAsync($"Upload failed: {ex.Message}").ConfigureAwait(false);
            return CliApp.ExitUploadFailed;
        }

        using (response)
        {
            if (response.StatusCode != HttpStatusCode.Created)
            {
                var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                await error.WriteLineAsync($"Upload failed: {(int)response.StatusCode} {response.ReasonPhrase} {Truncate(body)}").ConfigureAwait(false);
                if (teamCity)
                {
                    await output.WriteLineAsync(TeamCityMessages.BuildProblem($"mrSecScan upload failed: HTTP {(int)response.StatusCode}.", "mrsecscan_upload")).ConfigureAwait(false);
                }

                return CliApp.ExitUploadFailed;
            }

            UploadSummary? summary;
            try
            {
                summary = await response.Content.ReadFromJsonAsync<UploadSummary>(cancellationToken).ConfigureAwait(false);
            }
            catch (JsonException)
            {
                summary = null;
            }

            if (summary is null)
            {
                await output.WriteLineAsync("Uploaded.").ConfigureAwait(false);
                if (failOnNew is not null)
                {
                    await error.WriteLineAsync("Upload succeeded, but the server did not report new findings by severity, so --fail-on-new cannot be checked.").ConfigureAwait(false);
                    return CliApp.ExitPolicyFailed;
                }

                return CliApp.ExitOk;
            }

            var open = string.Join(", ", summary.OpenBySeverity.Select(kv => $"{kv.Key}: {kv.Value}"));
            await output.WriteLineAsync($"Uploaded scan {summary.ScanId}: {summary.Total} finding(s), {summary.New} new, {summary.Fixed} fixed, {summary.Reopened} reopened.").ConfigureAwait(false);
            await output.WriteLineAsync($"Open in project: {(open.Length == 0 ? "none" : open)}").ConfigureAwait(false);
            if (teamCity)
            {
                await output.WriteLineAsync(TeamCityMessages.BuildStatusSuffix($"mrSecScan: {summary.New} new, {summary.Fixed} fixed, {summary.Reopened} reopened")).ConfigureAwait(false);
                await output.WriteLineAsync(TeamCityMessages.Statistic("upload.new", summary.New)).ConfigureAwait(false);
                await output.WriteLineAsync(TeamCityMessages.Statistic("upload.fixed", summary.Fixed)).ConfigureAwait(false);
                await output.WriteLineAsync(TeamCityMessages.Statistic("upload.reopened", summary.Reopened)).ConfigureAwait(false);
                await output.WriteLineAsync(TeamCityMessages.Statistic("open.total", summary.OpenBySeverity.Values.Sum())).ConfigureAwait(false);
            }

            if (IsShelfBranch(branch))
            {
                if (summary.NewFingerprints is null)
                {
                    await error.WriteLineAsync("Upload succeeded, but the server did not report which findings are new, so a shelf build cannot report only new findings.").ConfigureAwait(false);
                    return CliApp.ExitPolicyFailed;
                }

                await ReportNewFindingsAsync(sarif, summary.NewFingerprints, output, teamCity).ConfigureAwait(false);
            }

            if (failOnNew is { } limit)
            {
                if (summary.NewBySeverity is null)
                {
                    await error.WriteLineAsync("Upload succeeded, but the server did not report new findings by severity, so --fail-on-new cannot be checked.").ConfigureAwait(false);
                    return CliApp.ExitPolicyFailed;
                }

                var count = summary.NewBySeverity
                    .Where(kv => SeverityExtensions.TryParse(kv.Key, out var severity) && severity >= limit)
                    .Sum(kv => kv.Value);
                if (count > 0)
                {
                    await error.WriteLineAsync($"Failing: {count} new finding(s) at or above '{limit.ToWireName()}' severity.").ConfigureAwait(false);
                    if (teamCity)
                    {
                        await output.WriteLineAsync(TeamCityMessages.BuildProblem(
                            $"mrSecScan: {count} new finding(s) at or above {limit.ToWireName()} severity.",
                            "mrsecscan_fail_on_new_" + limit.ToWireName())).ConfigureAwait(false);
                    }

                    return CliApp.ExitPolicyFailed;
                }
            }

            return CliApp.ExitOk;
        }
    }

    private static bool IsShelfBranch(string branch) =>
        branch.StartsWith("shelf/", StringComparison.Ordinal) && branch.Length > "shelf/".Length;

    /// <summary>Prints only the findings the server marked new. A shelf build must not report findings the project already has.</summary>
    private static async Task ReportNewFindingsAsync(string sarif, IReadOnlyList<string> fingerprints, TextWriter output, bool teamCity)
    {
        var wanted = fingerprints.ToHashSet(StringComparer.Ordinal);
        var reported = ReadFindings(sarif).Where(f => wanted.Contains(f.Fingerprint)).ToList();
        await output.WriteLineAsync($"New findings in this shelf: {reported.Count}").ConfigureAwait(false);
        foreach (var finding in reported)
        {
            await output.WriteLineAsync($"  [{finding.Severity}] {finding.Engine} {finding.RuleId} {finding.Path}:{finding.Line} {finding.Message}").ConfigureAwait(false);
        }

        if (!teamCity)
        {
            return;
        }

        foreach (var group in reported.GroupBy(f => f.Engine + ":" + f.RuleId, StringComparer.Ordinal))
        {
            var first = group.First();
            await output.WriteLineAsync(TeamCityMessages.Message("inspectionType",
                ("id", group.Key),
                ("name", first.RuleId),
                ("category", "mrSecScan code: " + first.Engine),
                ("description", first.RuleId + " reported by " + first.Engine + "."))).ConfigureAwait(false);
        }

        foreach (var finding in reported)
        {
            var severity = SeverityExtensions.TryParse(finding.Severity, out var parsed) ? parsed : Severity.Info;
            await output.WriteLineAsync(TeamCityMessages.Message("inspection",
                ("typeId", finding.Engine + ":" + finding.RuleId),
                ("message", $"[{finding.Severity}] {finding.Message}"),
                ("file", finding.Path),
                ("line", finding.Line.ToString(CultureInfo.InvariantCulture)),
                ("SEVERITY", TeamCityMessages.InspectionSeverity(severity)))).ConfigureAwait(false);
        }

        await output.WriteLineAsync(TeamCityMessages.Statistic("findings.total", reported.Count)).ConfigureAwait(false);
    }

    private static List<ShelfFinding> ReadFindings(string sarif)
    {
        var findings = new List<ShelfFinding>();
        using var document = JsonDocument.Parse(sarif);
        if (!document.RootElement.TryGetProperty("runs", out var runs))
        {
            return findings;
        }

        foreach (var run in runs.EnumerateArray())
        {
            if (!run.TryGetProperty("results", out var results))
            {
                continue;
            }

            foreach (var result in results.EnumerateArray())
            {
                if (!result.TryGetProperty("partialFingerprints", out var prints)
                    || !prints.TryGetProperty(SarifWriter.FingerprintKey, out var fingerprint)
                    || fingerprint.GetString() is not { } fp)
                {
                    continue;
                }

                var rule = result.TryGetProperty("ruleId", out var ruleId) ? ruleId.GetString() ?? "" : "";
                var message = result.TryGetProperty("message", out var msg) && msg.TryGetProperty("text", out var text) ? text.GetString() ?? rule : rule;
                var engine = "";
                var severity = "info";
                if (result.TryGetProperty("properties", out var properties))
                {
                    engine = properties.TryGetProperty("engine", out var engineValue) ? engineValue.GetString() ?? "" : "";
                    severity = properties.TryGetProperty("severity", out var severityValue) ? severityValue.GetString() ?? "info" : "info";
                }

                var path = "";
                var line = 1;
                if (result.TryGetProperty("locations", out var locations) && locations.GetArrayLength() > 0
                    && locations[0].TryGetProperty("physicalLocation", out var physical))
                {
                    if (physical.TryGetProperty("artifactLocation", out var artifact) && artifact.TryGetProperty("uri", out var uri))
                    {
                        path = uri.GetString() ?? "";
                    }

                    if (physical.TryGetProperty("region", out var region) && region.TryGetProperty("startLine", out var start) && start.TryGetInt32(out var startLine))
                    {
                        line = startLine;
                    }
                }

                findings.Add(new ShelfFinding(fp, engine, rule, message, severity, path, line));
            }
        }

        return findings;
    }

    private sealed record ShelfFinding(string Fingerprint, string Engine, string RuleId, string Message, string Severity, string Path, int Line);

    private static string Truncate(string text) => text.Length > 500 ? text[..500] + "..." : text;
}
