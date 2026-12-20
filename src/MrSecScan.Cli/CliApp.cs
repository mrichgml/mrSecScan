using MrSecScan.Core;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Licensing;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;
using MrSecScan.Core.Reporting;
using MrSecScan.Core.Sarif;
using MrSecScan.Core.Sbom;
using MrSecScan.Engines.Cpp;
using MrSecScan.Engines.DotNet;
using MrSecScan.Engines.FSharp;
using MrSecScan.Engines.Java;
using MrSecScan.Engines.Opengrep;
using MrSecScan.Engines.Rust;
using MrSecScan.Engines.Sca;

namespace MrSecScan.Cli;

/// <summary>Command-line entry point. Kept free of static state so it can be tested.</summary>
public static class CliApp
{
    public const int ExitOk = 0;
    public const int ExitPolicyFailed = 1;
    public const int ExitUsage = 2;
    public const int ExitUploadFailed = 3;

    private const string Usage = """
        mrsecscan - open source SAST, SBOM and licence scanning

        Usage:
          mrsecscan scan [path] [options]   Scan a directory (default: current directory)
          mrsecscan upload <sarif> [options] Send results to an mrSecScan server
          mrsecscan download-db [options]   Download OSV databases and the CISA KEV list for offline scans
          mrsecscan engines                 List engines and whether they are installed
          mrsecscan --version

        Scan options:
          -o, --output <file>               Write SARIF 2.1.0 to <file> (default: mrsecscan.sarif)
          -e, --engines <a,b>               Only run these engines (default: all installed)
          -p, --compile-commands <dir>      Directory containing compile_commands.json (C/C++)
          --fail-on <severity>              Exit 1 if any finding is at or above this severity
                                            (critical, high, medium, low, info)
          --sbom <file>                     Write an SBOM (needs the osv-scanner engine)
          --sbom-format <cyclonedx|spdx>    SBOM format (default: cyclonedx). SPDX writes 2.3 JSON
          --kev <file>                      CISA KEV catalogue JSON; listed CVEs raise severity
          --offline-db <folder>             Use only the OSV databases and kev.json in <folder>
                                            (OSV-Scanner --offline). Licence lookups stay off.
          --licence-policy <file>           Licence policy YAML (default: built-in policy, see
                                            docs/licence-policy.md)
          --no-licence-check                Do not evaluate component licences
          --strict                          Exit 1 if any engine reports a warning (e.g. could not
                                            reach the vulnerability database), so CI gates never
                                            pass on incomplete results
          --teamcity / --no-teamcity        Print TeamCity service messages (inspections, build
                                            statistics, build problems, artifacts). On by default
                                            when TEAMCITY_VERSION is set (inside TeamCity builds)

        Upload options (API key from the MRSECSCAN_API_KEY environment variable):
          --server <url>                    Server base URL (https; http only for localhost)
          --project <name>                  Project name (created on first upload)
          --branch <name>                   Branch or Perforce depot path scanned; only the
                                            project's default branch marks missing findings as fixed.
                                            shelf/<changelist> is a personal-build preview: it
                                            never changes finding state, and with --teamcity the
                                            build reports only findings that are new
          --commit <sha>                    Commit or Perforce changelist scanned
          --fail-on-new <severity>          Exit 1 if this upload creates new findings at or
                                            above this severity (critical, high, medium, low, info).
                                            Findings that were already on the server do not fail it
          --sbom <file>                     CycloneDX or SPDX 2.3 SBOM to store with the scan
          --allow-http                      Allow plain http to a non-local server (private
                                            networks only, e.g. Docker Compose)
          --teamcity / --no-teamcity        Add the upload summary to the TeamCity build status

        Download options:
          --ecosystems <a,b>                OSV ecosystem names, for example NuGet,Maven,crates.io
          -o, --output <folder>             Folder that will hold osv-scalibr/<ecosystem>/all.zip and kev.json

        Exit codes: 0 ok, 1 --fail-on or --fail-on-new threshold reached or --strict warning,
        2 usage error, 3 upload or download failed.
        """;

    public static IReadOnlyList<IEngineAdapter> DefaultEngines(IProcessRunner runner, KevCatalog? kev = null, string? offlineDatabase = null) =>
    [
        new ClangTidyAdapter(runner),
        new CppcheckAdapter(runner),
        new RoslynAnalyzersAdapter(runner),
        new SpotBugsAdapter(runner),
        new PmdAdapter(runner),
        new OpengrepAdapter(runner),
        new ClippyAdapter(runner),
        new FSharpLintAdapter(runner),
        new OsvScannerAdapter(runner, kev, offlineDatabase),
    ];

    public static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(args);
        var kevPath = OptionValue(args, "--kev");
        var offlineDb = OptionValue(args, "--offline-db");
        if (kevPath is null && !string.IsNullOrWhiteSpace(offlineDb))
        {
            var bundled = OfflineDatabase.KevPath(offlineDb);
            if (File.Exists(bundled))
            {
                kevPath = bundled;
            }
        }

        var kev = KevCatalog.Empty;
        if (kevPath is not null)
        {
            try
            {
                kev = KevCatalog.Load(kevPath);
            }
            catch (Exception ex) when (ex is IOException or System.Text.Json.JsonException or UnauthorizedAccessException or KeyNotFoundException)
            {
                await error.WriteLineAsync($"Could not read KEV catalogue: {ex.Message}").ConfigureAwait(false);
                return ExitUsage;
            }
        }

        args = WithTeamCityDefault(args, Environment.GetEnvironmentVariable(TeamCityMessages.DetectionVariable));
        return await RunAsync(args, output, error, DefaultEngines(new ProcessRunner(), kev, offlineDb), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Inside a TeamCity build, turn on TeamCity output unless the user chose either way.</summary>
    internal static string[] WithTeamCityDefault(string[] args, string? teamCityVersion) =>
        !string.IsNullOrEmpty(teamCityVersion) && args.Length > 0 && args[0] is "scan" or "upload"
            && !args.Contains("--teamcity") && !args.Contains("--no-teamcity")
            ? [.. args, "--teamcity"]
            : args;

    public static async Task<int> RunAsync(
        string[] args,
        TextWriter output,
        TextWriter error,
        IReadOnlyList<IEngineAdapter> engines,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        ArgumentNullException.ThrowIfNull(engines);

        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            await output.WriteLineAsync(Usage).ConfigureAwait(false);
            return args.Length == 0 ? ExitUsage : ExitOk;
        }

        switch (args[0])
        {
            case "--version":
                await output.WriteLineAsync(typeof(CliApp).Assembly.GetName().Version?.ToString() ?? "0.0.0").ConfigureAwait(false);
                return ExitOk;
            case "engines":
                foreach (var engine in engines)
                {
                    var state = engine.IsAvailable() ? "installed" : "not installed";
                    await output.WriteLineAsync($"{engine.Name,-12} {string.Join(',', engine.Languages),-8} {state}").ConfigureAwait(false);
                }

                return ExitOk;
            case "scan":
                return await ScanAsync(args[1..], output, error, engines, cancellationToken).ConfigureAwait(false);
            case "upload":
                using (var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) })
                {
                    return await UploadCommand.RunAsync(args[1..], output, error, http, Environment.GetEnvironmentVariable(UploadCommand.ApiKeyVariable), cancellationToken).ConfigureAwait(false);
                }

            case "download-db":
                using (var http = new HttpClient { Timeout = TimeSpan.FromMinutes(30) })
                {
                    return await DownloadDbCommand.RunAsync(args[1..], output, error, http, cancellationToken).ConfigureAwait(false);
                }

            default:
                await error.WriteLineAsync($"Unknown command '{args[0]}'.\n\n{Usage}").ConfigureAwait(false);
                return ExitUsage;
        }
    }

    private static async Task<int> ScanAsync(
        string[] args,
        TextWriter output,
        TextWriter error,
        IReadOnlyList<IEngineAdapter> engines,
        CancellationToken cancellationToken)
    {
        string? path = null;
        var outputFile = "mrsecscan.sarif";
        string? compileCommands = null;
        HashSet<string>? selected = null;
        Severity? failOn = null;
        string? sbomFile = null;
        string? sbomFormat = null;
        var strict = false;
        var licencePolicy = LicencePolicy.Default;
        var licenceCheck = true;
        var teamCity = false;
        string? offlineDb = null;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            string? Next() => i + 1 < args.Length ? args[++i] : null;
            switch (arg)
            {
                case "-o" or "--output":
                    outputFile = Next() ?? string.Empty;
                    break;
                case "-e" or "--engines":
                    selected = new HashSet<string>((Next() ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), StringComparer.OrdinalIgnoreCase);
                    break;
                case "-p" or "--compile-commands":
                    compileCommands = Next();
                    break;
                case "--sbom":
                    sbomFile = Next();
                    if (string.IsNullOrWhiteSpace(sbomFile))
                    {
                        await error.WriteLineAsync("--sbom needs a file name.").ConfigureAwait(false);
                        return ExitUsage;
                    }

                    break;
                case "--sbom-format":
                    sbomFormat = Next();
                    if (string.IsNullOrWhiteSpace(sbomFormat))
                    {
                        await error.WriteLineAsync("--sbom-format needs cyclonedx or spdx.").ConfigureAwait(false);
                        return ExitUsage;
                    }

                    break;
                case "--licence-policy":
                    var policyFile = Next();
                    try
                    {
                        licencePolicy = LicencePolicy.Load(policyFile ?? string.Empty);
                    }
                    catch (Exception ex) when (ex is IOException or FormatException or UnauthorizedAccessException or YamlDotNet.Core.YamlException)
                    {
                        await error.WriteLineAsync($"Could not read licence policy '{policyFile}': {ex.Message}").ConfigureAwait(false);
                        return ExitUsage;
                    }

                    break;
                case "--no-licence-check":
                    licenceCheck = false;
                    break;
                case "--strict":
                    strict = true;
                    break;
                case "--teamcity":
                    teamCity = true;
                    break;
                case "--no-teamcity":
                    teamCity = false;
                    break;
                case "--kev":
                    // Loaded before engines are built; see RunAsync.
                    Next();
                    break;
                case "--offline-db":
                    offlineDb = Next();
                    if (string.IsNullOrWhiteSpace(offlineDb))
                    {
                        await error.WriteLineAsync("--offline-db needs a folder.").ConfigureAwait(false);
                        return ExitUsage;
                    }

                    break;
                case "--fail-on":
                    if (!SeverityExtensions.TryParse(Next(), out var threshold))
                    {
                        await error.WriteLineAsync("--fail-on needs one of: critical, high, medium, low, info.").ConfigureAwait(false);
                        return ExitUsage;
                    }

                    failOn = threshold;
                    break;
                default:
                    if (arg.StartsWith('-') || path is not null)
                    {
                        await error.WriteLineAsync($"Unexpected argument '{arg}'.").ConfigureAwait(false);
                        return ExitUsage;
                    }

                    path = arg;
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(outputFile))
        {
            await error.WriteLineAsync("--output needs a file name.").ConfigureAwait(false);
            return ExitUsage;
        }

        if (sbomFormat is not null)
        {
            sbomFormat = sbomFormat.ToLowerInvariant();
            if (sbomFormat is not ("cyclonedx" or "spdx"))
            {
                await error.WriteLineAsync("--sbom-format needs cyclonedx or spdx.").ConfigureAwait(false);
                return ExitUsage;
            }

            if (sbomFile is null)
            {
                await error.WriteLineAsync("--sbom-format needs --sbom.").ConfigureAwait(false);
                return ExitUsage;
            }
        }
        else
        {
            sbomFormat = "cyclonedx";
        }

        if (offlineDb is not null)
        {
            try
            {
                OfflineDatabase.EnsureReady(Path.GetFullPath(offlineDb));
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                await error.WriteLineAsync(ex.Message).ConfigureAwait(false);
                return ExitUsage;
            }
        }

        var root = Path.GetFullPath(path ?? Directory.GetCurrentDirectory());
        if (!Directory.Exists(root))
        {
            await error.WriteLineAsync($"Directory not found: {root}").ConfigureAwait(false);
            return ExitUsage;
        }

        if (compileCommands is not null)
        {
            compileCommands = Path.GetFullPath(compileCommands);
            if (!File.Exists(Path.Combine(compileCommands, "compile_commands.json")))
            {
                await error.WriteLineAsync($"compile_commands.json not found in {compileCommands}").ConfigureAwait(false);
                return ExitUsage;
            }
        }

        var chosen = selected is null ? engines : engines.Where(e => selected.Contains(e.Name)).ToList();
        if (selected is not null)
        {
            var unknown = selected.Except(engines.Select(e => e.Name), StringComparer.OrdinalIgnoreCase).ToList();
            if (unknown.Count > 0)
            {
                await error.WriteLineAsync($"Unknown engine(s): {string.Join(", ", unknown)}. Run 'mrsecscan engines'.").ConfigureAwait(false);
                return ExitUsage;
            }
        }

        var evaluator = licenceCheck ? new LicenceEvaluator(licencePolicy) : null;
        var result = await new Scanner(chosen, evaluator).ScanAsync(new ScanContext(root, compileCommands), cancellationToken).ConfigureAwait(false);
        await File.WriteAllTextAsync(outputFile, SarifWriter.Write(result), cancellationToken).ConfigureAwait(false);

        foreach (var run in result.Runs)
        {
            await output.WriteLineAsync($"{run.Engine} {run.EngineVersion}: {run.Findings.Count} finding(s) in {run.Duration.TotalSeconds:F1}s").ConfigureAwait(false);
            foreach (var warning in run.Warnings)
            {
                await error.WriteLineAsync($"  warning: {warning}").ConfigureAwait(false);
            }
        }

        if (sbomFile is not null)
        {
            if (!result.Runs.Any(r => r.Components is not null))
            {
                await error.WriteLineAsync("  warning: no component inventory engine ran (install osv-scanner); SBOM will be empty.").ConfigureAwait(false);
            }

            var version = typeof(CliApp).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
            var sbomJson = sbomFormat == "spdx" ? SpdxWriter.Write(result, version) : CycloneDxWriter.Write(result, version);
            await File.WriteAllTextAsync(sbomFile, sbomJson, cancellationToken).ConfigureAwait(false);
            await output.WriteLineAsync($"SBOM: {result.Components.Count} component(s) written to {Path.GetFullPath(sbomFile)}").ConfigureAwait(false);
            foreach (var warning in result.Graph.Warnings)
            {
                await error.WriteLineAsync($"  warning: {warning}").ConfigureAwait(false);
            }

            foreach (var check in SbomMinimumElements.Check(result.Components, result.Graph.IsPresent))
            {
                await output.WriteLineAsync($"  [{(check.Passed ? "ok" : "gap")}] {check.Element}: {check.Detail}").ConfigureAwait(false);
            }
        }

        var bySeverity = result.Findings.GroupBy(f => f.Raw.Severity).OrderByDescending(g => g.Key)
            .Select(g => $"{g.Key.ToWireName()}: {g.Count()}");
        await output.WriteLineAsync($"Total: {result.Findings.Count} ({string.Join(", ", bySeverity)})").ConfigureAwait(false);
        await output.WriteLineAsync($"SARIF written to {Path.GetFullPath(outputFile)}").ConfigureAwait(false);

        if (teamCity)
        {
            var artifacts = new List<string> { Path.GetFullPath(outputFile) };
            if (sbomFile is not null)
            {
                artifacts.Add(Path.GetFullPath(sbomFile));
            }

            foreach (var line in TeamCityMessages.ForScan(result, artifacts))
            {
                await output.WriteLineAsync(line).ConfigureAwait(false);
            }
        }

        if (strict && result.Runs.Any(r => r.Warnings.Count > 0))
        {
            await error.WriteLineAsync("Failing (--strict): one or more engines reported warnings.").ConfigureAwait(false);
            if (teamCity)
            {
                var incomplete = string.Join(", ", result.Runs.Where(r => r.Warnings.Count > 0).Select(r => r.Engine));
                await output.WriteLineAsync(TeamCityMessages.BuildProblem($"mrSecScan --strict: incomplete results from {incomplete} (see build log).", "mrsecscan_strict")).ConfigureAwait(false);
            }

            return ExitPolicyFailed;
        }

        if (failOn is { } limit && result.Findings.Any(f => f.Raw.Severity >= limit))
        {
            var count = result.Findings.Count(f => f.Raw.Severity >= limit);
            await error.WriteLineAsync($"Failing: findings at or above '{limit.ToWireName()}' severity.").ConfigureAwait(false);
            if (teamCity)
            {
                await output.WriteLineAsync(TeamCityMessages.BuildProblem($"mrSecScan: {count} finding(s) at or above {limit.ToWireName()} severity.", "mrsecscan_fail_on_" + limit.ToWireName())).ConfigureAwait(false);
            }

            return ExitPolicyFailed;
        }

        return ExitOk;
    }

    private static string? OptionValue(string[] args, string name)
    {
        var index = Array.FindIndex(args, a => a == name);
        return index >= 0 && index + 1 < args.Length && !args[index + 1].StartsWith('-') ? args[index + 1] : null;
    }
}
