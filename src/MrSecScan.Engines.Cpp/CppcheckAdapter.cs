using System.Diagnostics;
using System.Globalization;
using System.Xml.Linq;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;

namespace MrSecScan.Engines.Cpp;

/// <summary>
/// Runs Cppcheck and parses its XML v2 report.
/// Licence: GPL-3.0. Executed as a separate process only; never linked or bundled.
/// </summary>
public sealed class CppcheckAdapter(IProcessRunner runner) : IEngineAdapter
{
    private const int BatchSize = 200;

    public string Name => "cppcheck";

    public IReadOnlyCollection<string> Languages { get; } = ["cpp", "c"];

    public bool IsAvailable() => runner.FindExecutable("cppcheck") is not null;

    public async Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        var executable = runner.FindExecutable("cppcheck") ?? "cppcheck";
        var versionOutput = (await runner.RunAsync(executable, ["--version"], context.Root, cancellationToken).ConfigureAwait(false)).StandardOutput;
        var version = versionOutput.Replace("Cppcheck", string.Empty, StringComparison.Ordinal).Trim();
        var findings = new List<RawFinding>();
        var warnings = new List<string>();

        var baseArguments = new List<string>
        {
            "--enable=warning,style,performance,portability",
            "--inconclusive",
            "--xml",
            "--xml-version=2",
            "--quiet",
            "--suppress=missingIncludeSystem",
        };

        IEnumerable<IReadOnlyList<string>> invocations;
        if (context.CompileCommandsDirectory is not null)
        {
            invocations = [[.. baseArguments, "--project=" + Path.Combine(context.CompileCommandsDirectory, "compile_commands.json")]];
        }
        else
        {
            var files = CppSources.Find(context);
            if (files.Count == 0)
            {
                warnings.Add("No C/C++ source files found.");
            }

            invocations = CppSources.Batches(files, BatchSize).Select(batch => (IReadOnlyList<string>)[.. baseArguments, .. batch]);
        }

        foreach (var arguments in invocations)
        {
            var result = await runner.RunAsync(executable, arguments, context.Root, cancellationToken).ConfigureAwait(false);
            if (result.ExitCode != 0)
            {
                warnings.Add($"cppcheck exited with code {result.ExitCode}.");
            }

            // Cppcheck writes the XML report to stderr.
            findings.AddRange(Parse(result.StandardError, context));
        }

        return new EngineRun(Name, version, findings, warnings, stopwatch.Elapsed);
    }

    public static IReadOnlyList<RawFinding> Parse(string xml, ScanContext context)
    {
        var start = xml.IndexOf("<?xml", StringComparison.Ordinal);
        if (start < 0)
        {
            return [];
        }

        var document = XDocument.Parse(xml[start..]);
        var findings = new List<RawFinding>();
        foreach (var error in document.Descendants("error"))
        {
            var severityText = (string?)error.Attribute("severity") ?? "style";
            if (severityText is "information" or "none" or "debug")
            {
                continue;
            }

            // The first <location> is the primary one; later ones are the trace.
            var location = error.Elements("location").FirstOrDefault();
            if (location is null)
            {
                continue;
            }

            var cwes = int.TryParse((string?)error.Attribute("cwe"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var cwe) && cwe > 0
                ? new[] { CweSeverity.Format(cwe) }
                : [];
            var severity = CweSeverity.ApplyFloor(MapSeverity(severityText), cwes);
            var line = int.TryParse((string?)location.Attribute("line"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var l) ? l : 1;
            int? column = int.TryParse((string?)location.Attribute("column"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var c) ? c : null;

            findings.Add(new RawFinding(
                "cppcheck",
                (string?)error.Attribute("id") ?? "unknown",
                (string?)error.Attribute("msg") ?? string.Empty,
                severity,
                new SourceLocation(context.Relativise((string?)location.Attribute("file") ?? string.Empty), line, column),
                cwes));
        }

        return findings;
    }

    internal static Severity MapSeverity(string severity) => severity switch
    {
        "error" => Severity.High,
        "warning" => Severity.Medium,
        _ => Severity.Low,
    };
}
