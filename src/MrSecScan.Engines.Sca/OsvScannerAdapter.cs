using System.Diagnostics;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;

namespace MrSecScan.Engines.Sca;

/// <summary>
/// Software composition analysis with OSV-Scanner (Apache-2.0): finds components in lock files and manifests
/// (NuGet, Maven, Gradle, Cargo, Conan, npm, PyPI, Go, ...) and matches them against OSV.dev advisories.
/// Components feed the SBOM; vulnerabilities become findings. Needs network access to api.osv.dev (and
/// api.deps.dev for Maven transitive resolution) unless an offline database is configured
/// (<c>--offline-db</c> or <c>MRSECSCAN_OSV_OFFLINE=1</c>).
/// </summary>
public sealed class OsvScannerAdapter(IProcessRunner runner, KevCatalog? kev = null, string? offlineDatabase = null) : IEngineAdapter
{
    private readonly KevCatalog _kev = kev ?? KevCatalog.Empty;
    private readonly string? _offlineDatabase = string.IsNullOrWhiteSpace(offlineDatabase) ? null : Path.GetFullPath(offlineDatabase);

    public string Name => "osv-scanner";

    public IReadOnlyCollection<string> Languages { get; } = ["sca"];

    public bool IsAvailable() => runner.FindExecutable("osv-scanner") is not null;

    public async Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        var executable = runner.FindExecutable("osv-scanner") ?? "osv-scanner";
        var strictOffline = _offlineDatabase is not null;
        var offline = strictOffline || Environment.GetEnvironmentVariable("MRSECSCAN_OSV_OFFLINE") == "1";
        var versionOutput = await runner.RunAsync(executable, ["--version"], context.Root, cancellationToken).ConfigureAwait(false);
        var version = ParseVersion(versionOutput.StandardOutput);

        IReadOnlyDictionary<string, string>? environment = null;
        if (_offlineDatabase is not null)
        {
            try
            {
                OfflineDatabase.EnsureReady(_offlineDatabase);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                return new EngineRun(Name, version, [], [$"Offline database unusable: {ex.Message}"], stopwatch.Elapsed, []);
            }

            environment = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                [OfflineDatabase.CacheEnvironmentVariable] = _offlineDatabase,
            };
        }

        var result = await runner.RunAsync(executable, BuildArguments(context.Root, offline, strictOffline), context.Root, environment, cancellationToken).ConfigureAwait(false);
        var warnings = new List<string>();

        // 0 = no vulnerabilities, 1 = vulnerabilities found; anything else is an error.
        if (result.ExitCode is not (0 or 1))
        {
            warnings.Add($"osv-scanner exited with code {result.ExitCode}: {LastLine(result.StandardError)}");
        }

        if (result.StandardError.Contains("Error running", StringComparison.Ordinal))
        {
            warnings.Add("osv-scanner could not reach its vulnerability or package databases; vulnerability results are incomplete.");
        }

        var start = result.StandardOutput.IndexOf('{', StringComparison.Ordinal);
        if (start < 0)
        {
            warnings.Add("osv-scanner produced no JSON output.");
            return new EngineRun(Name, version, [], warnings, stopwatch.Elapsed, []);
        }

        var (components, findings) = OsvScannerOutput.Parse(result.StandardOutput[start..], context, _kev);
        if (components.Count == 0)
        {
            warnings.Add("No package manifests or lock files found.");
        }

        return new EngineRun(Name, version, findings, warnings, stopwatch.Elapsed, components);
    }

    internal static IReadOnlyList<string> BuildArguments(string root, bool offline, bool strictOffline = false)
    {
        var arguments = new List<string> { "scan", "source", "--recursive", "--all-packages", "--allow-no-lockfiles", "--format", "json" };
        if (strictOffline)
        {
            // --offline blocks every network feature. --no-resolve keeps Maven from calling deps.dev.
            arguments.AddRange(["--offline", "--no-resolve"]);
        }
        else if (offline)
        {
            arguments.AddRange(["--offline-vulnerabilities", "--no-resolve"]);
        }
        else
        {
            // Licence data comes from deps.dev; without it every component would be "unknown".
            arguments.Add("--licenses");
        }

        arguments.Add(root);
        return arguments;
    }

    internal static string? ParseVersion(string output)
    {
        const string prefix = "osv-scanner version:";
        var line = output.Split('\n').FirstOrDefault(l => l.StartsWith(prefix, StringComparison.Ordinal));
        return line?[prefix.Length..].Trim();
    }

    private static string LastLine(string text) =>
        text.Split('\n', StringSplitOptions.RemoveEmptyEntries).LastOrDefault()?.Trim() ?? string.Empty;
}
