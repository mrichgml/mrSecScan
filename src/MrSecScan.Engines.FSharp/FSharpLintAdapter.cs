using System.Diagnostics;
using System.Text.RegularExpressions;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;

namespace MrSecScan.Engines.FSharp;

/// <summary>
/// Runs FSharpLint (MIT) as a separate process and maps defect-oriented rules to findings.
/// FSharpLint has no SARIF writer (as of 0.27.2); this adapter parses the MSBuild warning format.
/// Typed analysis restores and compiles the scanned project, so untrusted repositories need a
/// disposable environment, as with the Roslyn and Clippy engines.
/// </summary>
public sealed partial class FSharpLintAdapter(IProcessRunner runner) : IEngineAdapter
{
    /// <summary>Overrides the lint configuration shipped next to the CLI.</summary>
    public const string ConfigVariable = "MRSECSCAN_FSHARPLINT_CONFIG";

    internal const string ToolName = "dotnet-fsharplint";
    internal const string AlternateToolName = "fsharplint";

    /// <summary>
    /// Defect, exception-handling and partial-function rules. Style, naming and formatting
    /// warnings from FSharpLint's default set are dropped so SARIF stays security-focused.
    /// </summary>
    private static readonly Dictionary<string, (string Cwe, Severity Severity, string Fallback)> SecurityRules = new(StringComparer.Ordinal)
    {
        ["FL0016"] = ("CWE-685", Severity.Medium, "failwith was passed more than one argument."),
        ["FL0017"] = ("CWE-685", Severity.Medium, "raise was passed more than one argument."),
        ["FL0018"] = ("CWE-685", Severity.Medium, "nullArg was passed more than one argument."),
        ["FL0019"] = ("CWE-685", Severity.Medium, "invalidOp was passed more than one argument."),
        ["FL0020"] = ("CWE-685", Severity.Medium, "invalidArg was not passed exactly two arguments."),
        ["FL0021"] = ("CWE-685", Severity.Medium, "failwithf argument count does not match the format string."),
        ["FL0066"] = ("CWE-754", Severity.Medium, "A partial function was used; invalid input throws."),
        ["FL0072"] = ("CWE-755", Severity.Medium, "failwith was used with an empty message or an exception was swallowed."),
        ["FL0073"] = ("CWE-755", Severity.Medium, "An exception was re-thrown with raise instead of reraise()."),
        ["FL0085"] = ("CWE-674", Severity.Medium, "A recursive function is not tail-recursive and can overflow the stack."),
        ["FL0090"] = ("CWE-833", Severity.Medium, "Async.RunSynchronously in library code can deadlock the caller."),
    };

    public string Name => "fsharplint";

    public IReadOnlyCollection<string> Languages { get; } = ["fsharp"];

    public string ConfigPath { get; } = Environment.GetEnvironmentVariable(ConfigVariable)
        ?? Path.Combine(AppContext.BaseDirectory, "fsharplint.json");

    public bool IsAvailable() => FindTool() is not null;

    public async Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var stopwatch = Stopwatch.StartNew();
        var executable = FindTool() ?? ToolName;
        var versionOutput = await runner.RunAsync(executable, ["--version"], context.Root, cancellationToken).ConfigureAwait(false);
        var version = ParseVersion(versionOutput.StandardOutput + "\n" + versionOutput.StandardError);
        var targets = FSharpProjects.Discover(context.Root);
        if (targets.Count == 0)
        {
            return new EngineRun(Name, version, [], ["No F# solution, project or source file found."], stopwatch.Elapsed);
        }

        var findings = new List<RawFinding>();
        var warnings = new List<string>();
        var config = File.Exists(ConfigPath) ? ConfigPath : null;
        if (config is null)
        {
            warnings.Add($"FSharpLint config not found at {ConfigPath}; using the tool default (partial functions stay disabled).");
        }

        foreach (var target in targets)
        {
            var result = await runner.RunAsync(executable, BuildArguments(target.Path, config), target.WorkingDirectory, cancellationToken).ConfigureAwait(false);
            var parsed = Parse(result.StandardOutput + "\n" + result.StandardError, context);
            findings.AddRange(parsed);
            if (result.ExitCode is not (0 or 255) && parsed.Count == 0)
            {
                warnings.Add($"dotnet-fsharplint exited with code {result.ExitCode} for {context.Relativise(target.Path)}: {FirstLine(result.StandardError + result.StandardOutput)}");
            }
        }

        return new EngineRun(Name, version, Deduplicate(findings), warnings, stopwatch.Elapsed);
    }

    internal static IReadOnlyList<string> BuildArguments(string target, string? configPath)
    {
        var arguments = new List<string> { "--format", "msbuild", "lint" };
        if (configPath is not null)
        {
            arguments.Add("--lint-config");
            arguments.Add(configPath);
        }

        arguments.Add(target);
        return arguments;
    }

    /// <summary>Parses FSharpLint MSBuild output. Style rules and generated files under obj/bin are ignored.</summary>
    public static IReadOnlyList<RawFinding> Parse(string output, ScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var findings = new List<RawFinding>();
        foreach (var raw in output.Split('\n'))
        {
            var match = MsBuildLine().Match(raw.TrimEnd('\r'));
            if (!match.Success)
            {
                continue;
            }

            var rule = match.Groups["rule"].Value;
            if (!SecurityRules.TryGetValue(rule, out var mapped))
            {
                continue;
            }

            var resolved = match.Groups["path"].Value;
            var path = context.Relativise(resolved);
            if (IsOutsideOrGenerated(path))
            {
                continue;
            }

            var line = int.Parse(match.Groups["line"].Value, System.Globalization.CultureInfo.InvariantCulture);
            var column = int.Parse(match.Groups["col"].Value, System.Globalization.CultureInfo.InvariantCulture);
            var message = match.Groups["msg"].Value.Trim();
            if (message.Length == 0)
            {
                message = mapped.Fallback;
            }

            var cwes = new[] { mapped.Cwe };
            var severity = CweSeverity.ApplyFloor(mapped.Severity, cwes);
            findings.Add(new RawFinding("fsharplint", rule, message, severity, new SourceLocation(path, line, column), cwes));
        }

        return findings;
    }

    internal static string? ParseVersion(string output)
    {
        var match = VersionLine().Match(output);
        return match.Success ? match.Groups[1].Value : NullIfEmpty(output.Trim().Split('\n')[0]);
    }

    internal static IReadOnlyList<RawFinding> Deduplicate(IEnumerable<RawFinding> findings) =>
        findings.DistinctBy(f => (f.RuleId, f.Location.Path, f.Location.StartLine, f.Location.StartColumn)).ToList();

    private string? FindTool() => runner.FindExecutable(ToolName) ?? runner.FindExecutable(AlternateToolName);

    private static bool IsOutsideOrGenerated(string path) =>
        path.StartsWith("../", StringComparison.Ordinal)
        || path.Contains("/obj/", StringComparison.Ordinal)
        || path.Contains("/bin/", StringComparison.Ordinal)
        || path.StartsWith("obj/", StringComparison.Ordinal)
        || path.StartsWith("bin/", StringComparison.Ordinal);

    private static string? NullIfEmpty(string value) => value.Length == 0 ? null : value;

    private static string FirstLine(string text) => text.Split('\n', 2)[0].Trim();

    [GeneratedRegex(@"^(?<path>.+)\((?<line>\d+),(?<col>\d+),(?<eline>\d+),(?<ecol>\d+)\):\s*FSharpLint\s+(?<level>warning|error)\s+(?<rule>FL\d+):\s*(?<msg>.*)$")]
    private static partial Regex MsBuildLine();

    [GeneratedRegex(@"Current version:\s*(\d+\.\d+\.\d+)")]
    private static partial Regex VersionLine();
}
