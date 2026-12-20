using System.Diagnostics;
using System.Text.RegularExpressions;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;

namespace MrSecScan.Engines.Cpp;

/// <summary>
/// Runs clang-tidy with the Clang Static Analyzer (clang-analyzer-*), CERT and bugprone checks.
/// Licence: Apache-2.0 WITH LLVM-exception. Runs as a separate process.
/// </summary>
public sealed partial class ClangTidyAdapter(IProcessRunner runner) : IEngineAdapter
{
    public const string Checks = "-*,clang-diagnostic-format-security,clang-analyzer-*,cert-*,bugprone-*,-bugprone-easily-swappable-parameters";
    private const int BatchSize = 50;

    private static readonly Dictionary<string, string> RuleCwes = new(StringComparer.Ordinal)
    {
        ["clang-analyzer-security.insecureAPI.strcpy"] = "CWE-120",
        ["clang-analyzer-security.insecureAPI.gets"] = "CWE-242",
        ["clang-analyzer-security.insecureAPI.rand"] = "CWE-338",
        ["clang-analyzer-security.insecureAPI.mktemp"] = "CWE-377",
        ["clang-analyzer-core.NullDereference"] = "CWE-476",
        ["clang-analyzer-core.uninitialized.UndefReturn"] = "CWE-457",
        ["clang-analyzer-core.uninitialized.Assign"] = "CWE-457",
        ["clang-analyzer-core.UndefinedBinaryOperatorResult"] = "CWE-457",
        ["clang-analyzer-core.DivideZero"] = "CWE-369",
        ["clang-analyzer-alpha.security.ArrayBoundV2"] = "CWE-787",
        ["cert-env33-c"] = "CWE-78",
        ["cert-err33-c"] = "CWE-252",
        ["cert-msc30-c"] = "CWE-338",
        ["cert-msc50-cpp"] = "CWE-338",
        ["clang-diagnostic-format-security"] = "CWE-134",
        ["bugprone-integer-division"] = "CWE-682",
        ["bugprone-signed-char-misuse"] = "CWE-704",
    };

    public string Name => "clang-tidy";

    public IReadOnlyCollection<string> Languages { get; } = ["cpp", "c"];

    public bool IsAvailable() => runner.FindExecutable("clang-tidy") is not null;

    public async Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        var executable = runner.FindExecutable("clang-tidy") ?? "clang-tidy";
        var version = ParseVersion((await runner.RunAsync(executable, ["--version"], context.Root, cancellationToken).ConfigureAwait(false)).StandardOutput);
        var findings = new List<RawFinding>();
        var warnings = new List<string>();

        var files = CppSources.Find(context);
        // The Windows runner's MSVC headers need a newer Clang than the LLVM on PATH. MinGW headers from gcc do not.
        var windowsTarget = await WindowsTargetAsync(context, cancellationToken).ConfigureAwait(false);
        foreach (var batch in CppSources.Batches(files, BatchSize))
        {
            var arguments = new List<string> { "--checks=" + Checks, "--extra-arg=-Wformat-security", "--quiet" };
            if (windowsTarget is not null)
            {
                arguments.Add("--extra-arg=--target=" + windowsTarget);
            }
            if (context.CompileCommandsDirectory is not null)
            {
                arguments.Add("-p");
                arguments.Add(context.CompileCommandsDirectory);
                arguments.AddRange(batch);
            }
            else
            {
                arguments.AddRange(batch);
                arguments.Add("--");
            }

            var result = await runner.RunAsync(executable, arguments, context.Root, cancellationToken).ConfigureAwait(false);
            var parsed = Parse(result.StandardOutput, context);
            findings.AddRange(parsed);
            if (result.ExitCode != 0 && parsed.Count == 0)
            {
                warnings.Add($"clang-tidy exited with code {result.ExitCode}: {FirstLine(result.StandardError)}");
            }
        }

        if (files.Count == 0)
        {
            warnings.Add("No C/C++ source files found.");
        }

        return new EngineRun(Name, version, findings, warnings, stopwatch.Elapsed);
    }

    /// <summary>Parses clang-tidy's text diagnostics. "note:" lines and compiler errors without a check name are ignored.</summary>
    public static IReadOnlyList<RawFinding> Parse(string output, ScanContext context)
    {
        var findings = new List<RawFinding>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var line in output.Split('\n'))
        {
            var match = DiagnosticLine().Match(line.TrimEnd('\r'));
            if (!match.Success)
            {
                continue;
            }

            var path = context.Relativise(match.Groups["file"].Value);
            var lineNumber = int.Parse(match.Groups["line"].Value, System.Globalization.CultureInfo.InvariantCulture);
            var column = int.Parse(match.Groups["col"].Value, System.Globalization.CultureInfo.InvariantCulture);
            var rule = match.Groups["rule"].Value.Split(',')[0];
            var message = match.Groups["message"].Value.Trim();

            // clang-tidy repeats diagnostics from headers once per including file.
            if (!seen.Add($"{path}:{lineNumber}:{column}:{rule}"))
            {
                continue;
            }

            var cwes = CwesFor(rule, message);
            var severity = CweSeverity.ApplyFloor(BaseSeverity(rule, match.Groups["kind"].Value), cwes);
            findings.Add(new RawFinding("clang-tidy", rule, message, severity, new SourceLocation(path, lineNumber, column), cwes));
        }

        return findings;
    }

    internal static Severity BaseSeverity(string rule, string kind)
    {
        if (kind == "error")
        {
            return Severity.High;
        }

        if (rule.StartsWith("clang-analyzer-security.", StringComparison.Ordinal)
            || rule.StartsWith("clang-analyzer-core.", StringComparison.Ordinal)
            || rule.StartsWith("clang-analyzer-unix.", StringComparison.Ordinal)
            || rule.StartsWith("clang-analyzer-cplusplus.", StringComparison.Ordinal))
        {
            return Severity.High;
        }

        return rule.StartsWith("cert-", StringComparison.Ordinal) || rule.StartsWith("clang-diagnostic-", StringComparison.Ordinal)
            ? Severity.Medium
            : Severity.Low;
    }

    internal static IReadOnlyList<string> CwesFor(string rule, string message)
    {
        var cwes = new List<string>();
        if (rule == "clang-analyzer-unix.Malloc" || rule == "clang-analyzer-cplusplus.NewDelete")
        {
            if (message.Contains("after it is freed", StringComparison.OrdinalIgnoreCase)
                || message.Contains("after it is released", StringComparison.OrdinalIgnoreCase))
            {
                cwes.Add("CWE-416");
            }
            else if (message.Contains("leak", StringComparison.OrdinalIgnoreCase))
            {
                cwes.Add("CWE-401");
            }
            else if (message.Contains("released memory", StringComparison.OrdinalIgnoreCase)
                     || message.Contains("freed twice", StringComparison.OrdinalIgnoreCase))
            {
                cwes.Add("CWE-415");
            }
        }
        else if (RuleCwes.TryGetValue(rule, out var mapped))
        {
            cwes.Add(mapped);
        }

        foreach (Match m in CweInMessage().Matches(message))
        {
            var cwe = "CWE-" + m.Groups[1].Value;
            if (!cwes.Contains(cwe))
            {
                cwes.Add(cwe);
            }
        }

        return cwes;
    }

    private async Task<string?> WindowsTargetAsync(ScanContext context, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows() || context.CompileCommandsDirectory is not null)
        {
            return null;
        }

        var gcc = runner.FindExecutable("gcc");
        if (gcc is null)
        {
            return null;
        }

        var machine = (await runner.RunAsync(gcc, ["-dumpmachine"], context.Root, cancellationToken).ConfigureAwait(false)).StandardOutput.Trim();
        return machine.Length > 0 && machine.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') ? machine : null;
    }

    internal static string? ParseVersion(string output)
    {
        var match = VersionLine().Match(output);
        return match.Success ? match.Groups[1].Value : null;
    }

    private static string FirstLine(string text) => text.Split('\n', 2)[0].Trim();

    // Greedy file match: a Windows path starts with a drive letter and a colon, so the split is the colon before the line number.
    [GeneratedRegex(@"^(?<file>.+):(?<line>\d+):(?<col>\d+): (?<kind>warning|error): (?<message>.*) \[(?<rule>[A-Za-z0-9_.,\-]+)\]$")]
    private static partial Regex DiagnosticLine();

    [GeneratedRegex(@"CWE-(\d+)")]
    private static partial Regex CweInMessage();

    [GeneratedRegex(@"LLVM version (\S+)")]
    private static partial Regex VersionLine();
}
