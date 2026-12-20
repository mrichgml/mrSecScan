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
    private readonly Dictionary<string, bool> _libraryLoads = new(StringComparer.Ordinal);

    public string Name => "cppcheck";

    public IReadOnlyCollection<string> Languages { get; } = ["cpp", "c"];

    public bool IsAvailable() => FindUsableExecutable() is not null;

    public async Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        var executable = FindUsableExecutable();
        if (executable is null)
        {
            return new EngineRun(
                Name,
                null,
                [],
                ["cppcheck is not installed, or the copy on PATH cannot load std.cfg."],
                stopwatch.Elapsed);
        }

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

            // Relative paths: the working directory is the scan root. Cppcheck on Windows
            // reports "could not find or open" for some absolute paths and exits 1, with the
            // message on stdout and an empty XML stream.
            invocations = CppSources.Batches(files, BatchSize).Select(batch =>
                (IReadOnlyList<string>)[.. baseArguments, .. batch.Select(file => RelativeFile(context.Root, file))]);
        }

        foreach (var arguments in invocations)
        {
            var result = await runner.RunAsync(executable, arguments, context.Root, cancellationToken).ConfigureAwait(false);
            // Cppcheck writes the XML report to stderr. Command-line errors go to stdout.
            var xml = result.StandardError.Contains("<?xml", StringComparison.Ordinal) ? result.StandardError : result.StandardOutput;
            var parsed = Parse(xml, context);
            findings.AddRange(parsed);
            if (result.ExitCode != 0)
            {
                var detail = FirstLine(result.StandardOutput);
                if (detail.Length == 0)
                {
                    detail = FirstLine(result.StandardError);
                }

                warnings.Add(detail.Length == 0
                    ? $"cppcheck exited with code {result.ExitCode}."
                    : $"cppcheck exited with code {result.ExitCode}: {detail}");
            }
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

    internal static string RelativeFile(string root, string file)
    {
        var relative = Path.GetRelativePath(root, file);
        return relative.Replace('\\', '/');
    }

    /// <summary>
    /// First cppcheck on PATH that can load <c>std.cfg</c>. Strawberry Perl ships a Windows
    /// build whose library path is a directory from the machine that compiled it, so
    /// <c>--version</c> succeeds and a scan then exits with "Failed to load library configuration file".
    /// </summary>
    internal string? FindUsableExecutable()
    {
        foreach (var candidate in runner.FindExecutables("cppcheck"))
        {
            if (CanLoadLibrary(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    private bool CanLoadLibrary(string executable)
    {
        if (_libraryLoads.TryGetValue(executable, out var cached))
        {
            return cached;
        }

        var usable = ProbeLibrary(executable);
        _libraryLoads[executable] = usable;
        return usable;
    }

    private bool ProbeLibrary(string executable)
    {
        var directory = Path.Combine(Path.GetTempPath(), "mrsecscan-cppcheck-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(directory);
            var source = Path.Combine(directory, "probe.c");
            File.WriteAllText(source, "int main(void) { return 0; }\n");
            var result = runner.RunAsync(
                executable,
                ["--quiet", "--xml", "--xml-version=2", source],
                directory,
                CancellationToken.None).GetAwaiter().GetResult();
            var output = result.StandardOutput + '\n' + result.StandardError;
            return !output.Contains("Failed to load library configuration file", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
        finally
        {
            try
            {
                if (Directory.Exists(directory))
                {
                    Directory.Delete(directory, recursive: true);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }

    private static string FirstLine(string text)
    {
        var line = text.Split('\n', 2)[0].Trim();
        return line.StartsWith("<?xml", StringComparison.Ordinal) ? string.Empty : line;
    }

    internal static Severity MapSeverity(string severity) => severity switch
    {
        "error" => Severity.High,
        "warning" => Severity.Medium,
        _ => Severity.Low,
    };
}
