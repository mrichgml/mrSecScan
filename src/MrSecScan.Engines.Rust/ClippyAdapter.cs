using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;

namespace MrSecScan.Engines.Rust;

/// <summary>
/// Runs <c>cargo clippy --message-format=json</c> and maps security-relevant lints to findings.
/// Licence: MIT OR Apache-2.0. Runs as a separate process. Clippy needs a working Cargo build of
/// the scanned crate (and a C linker when a dependency has a build script).
/// </summary>
public sealed partial class ClippyAdapter(IProcessRunner runner) : IEngineAdapter
{
    /// <summary>
    /// Allow-by-default restriction lints enabled for a scan, plus default-on lints that are
    /// already security-relevant. Style and complexity lints from <c>clippy::all</c> are ignored.
    /// </summary>
    internal static readonly string[] EnabledLints =
    [
        "clippy::mem_forget",
        "clippy::unwrap_used",
        "clippy::expect_used",
        "clippy::panic",
        "clippy::todo",
        "clippy::unimplemented",
        "clippy::unreachable",
        "clippy::indexing_slicing",
        "clippy::string_slice",
        "clippy::arithmetic_side_effects",
        "clippy::cast_ptr_alignment",
        "clippy::transmute_ptr_to_ptr",
        "clippy::transmute_undefined_repr",
        "clippy::wrong_transmute",
        "clippy::unsound_collection_transmute",
        "clippy::dangling_pointers_from_temporaries",
        "clippy::not_unsafe_ptr_arg_deref",
        "clippy::mut_from_ref",
        "clippy::uninit_assumed_init",
        "clippy::uninit_vec",
        "clippy::out_of_bounds_indexing",
    ];

    private static readonly Dictionary<string, (string Cwe, Severity Severity)> SecurityLints = new(StringComparer.Ordinal)
    {
        ["clippy::mem_forget"] = ("CWE-401", Severity.Medium),
        ["clippy::unwrap_used"] = ("CWE-754", Severity.Medium),
        ["clippy::expect_used"] = ("CWE-754", Severity.Low),
        ["clippy::panic"] = ("CWE-248", Severity.Medium),
        ["clippy::todo"] = ("CWE-248", Severity.Medium),
        ["clippy::unimplemented"] = ("CWE-248", Severity.Medium),
        ["clippy::unreachable"] = ("CWE-248", Severity.Low),
        ["clippy::indexing_slicing"] = ("CWE-129", Severity.Medium),
        ["clippy::string_slice"] = ("CWE-129", Severity.Medium),
        ["clippy::arithmetic_side_effects"] = ("CWE-190", Severity.Medium),
        ["clippy::cast_ptr_alignment"] = ("CWE-704", Severity.High),
        ["clippy::transmute_ptr_to_ptr"] = ("CWE-704", Severity.High),
        ["clippy::transmute_undefined_repr"] = ("CWE-704", Severity.High),
        ["clippy::wrong_transmute"] = ("CWE-704", Severity.High),
        ["clippy::unsound_collection_transmute"] = ("CWE-704", Severity.High),
        ["clippy::dangling_pointers_from_temporaries"] = ("CWE-416", Severity.High),
        ["clippy::not_unsafe_ptr_arg_deref"] = ("CWE-119", Severity.High),
        ["clippy::mut_from_ref"] = ("CWE-704", Severity.High),
        ["clippy::uninit_assumed_init"] = ("CWE-457", Severity.High),
        ["clippy::uninit_vec"] = ("CWE-457", Severity.High),
        ["clippy::out_of_bounds_indexing"] = ("CWE-125", Severity.High),
    };

    public string Name => "clippy";

    public IReadOnlyCollection<string> Languages { get; } = ["rust"];

    public bool IsAvailable() => runner.FindExecutable("cargo") is not null;

    public async Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var stopwatch = Stopwatch.StartNew();
        var executable = runner.FindExecutable("cargo") ?? "cargo";
        var versionOutput = await runner.RunAsync(executable, ["clippy", "--version"], context.Root, cancellationToken).ConfigureAwait(false);
        var version = ParseVersion(versionOutput.StandardOutput + "\n" + versionOutput.StandardError);
        var projects = RustProjects.Discover(context.Root);
        if (projects.Count == 0)
        {
            return new EngineRun(Name, version, [], ["No Cargo.toml found."], stopwatch.Elapsed);
        }

        var findings = new List<RawFinding>();
        var warnings = new List<string>();
        foreach (var project in projects)
        {
            var arguments = BuildArguments(project.ManifestPath, project.HasLockfile);
            var result = await runner.RunAsync(executable, arguments, project.Directory, cancellationToken).ConfigureAwait(false);
            var parsed = Parse(result.StandardOutput, context, project.Directory);
            findings.AddRange(parsed);
            if (result.ExitCode != 0 && parsed.Count == 0)
            {
                warnings.Add($"cargo clippy exited with code {result.ExitCode} for {context.Relativise(project.ManifestPath)}: {FirstLine(result.StandardError)}");
            }
        }

        return new EngineRun(Name, version, findings, warnings, stopwatch.Elapsed);
    }

    internal static IReadOnlyList<string> BuildArguments(string manifestPath, bool locked)
    {
        var arguments = new List<string> { "clippy", "--manifest-path", manifestPath, "--all-targets", "--message-format=json" };
        if (locked)
        {
            arguments.Add("--locked");
        }

        arguments.Add("--");
        foreach (var lint in EnabledLints)
        {
            arguments.Add("-W");
            arguments.Add(lint);
        }

        return arguments;
    }

    /// <summary>Parses Cargo's JSON message stream. Non-diagnostic lines and non-security lints are ignored.</summary>
    public static IReadOnlyList<RawFinding> Parse(string output, ScanContext context, string? crateDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(context);
        var findings = new List<RawFinding>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] != '{')
            {
                continue;
            }

            JsonDocument document;
            try
            {
                document = JsonDocument.Parse(line);
            }
            catch (JsonException)
            {
                continue;
            }

            using (document)
            {
                var root = document.RootElement;
                if (!root.TryGetProperty("reason", out var reason) || reason.GetString() != "compiler-message")
                {
                    continue;
                }

                if (!root.TryGetProperty("message", out var message))
                {
                    continue;
                }

                var level = message.TryGetProperty("level", out var levelElement) ? levelElement.GetString() : null;
                if (level is not ("warning" or "error"))
                {
                    continue;
                }

                var rule = ReadRule(message);
                if (rule is null || !SecurityLints.TryGetValue(rule, out var mapped))
                {
                    continue;
                }

                if (!TryPrimarySpan(message, out var fileName, out var lineNumber, out var column))
                {
                    continue;
                }

                var resolved = ResolvePath(fileName, crateDirectory);
                var path = context.Relativise(resolved);
                if (path.StartsWith("../", StringComparison.Ordinal) || path.Contains("/target/", StringComparison.Ordinal) || path.StartsWith("target/", StringComparison.Ordinal))
                {
                    continue;
                }

                if (!seen.Add($"{path}:{lineNumber}:{column}:{rule}"))
                {
                    continue;
                }

                var text = message.TryGetProperty("message", out var textElement) ? textElement.GetString()?.Trim() ?? rule : rule;
                var cwes = new[] { mapped.Cwe };
                var severity = CweSeverity.ApplyFloor(level == "error" ? Severity.High : mapped.Severity, cwes);
                findings.Add(new RawFinding("clippy", rule, text, severity, new SourceLocation(path, lineNumber, column), cwes));
            }
        }

        return findings;
    }

    internal static string? ParseVersion(string output)
    {
        var match = VersionLine().Match(output);
        return match.Success ? match.Groups[1].Value : NullIfEmpty(output.Trim().Split('\n')[0]);
    }

    private static string? ReadRule(JsonElement message)
    {
        if (!message.TryGetProperty("code", out var code) || code.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        return code.TryGetProperty("code", out var id) ? id.GetString() : null;
    }

    private static bool TryPrimarySpan(JsonElement message, out string fileName, out int lineNumber, out int? column)
    {
        fileName = string.Empty;
        lineNumber = 1;
        column = null;
        if (!message.TryGetProperty("spans", out var spans) || spans.ValueKind != JsonValueKind.Array || spans.GetArrayLength() == 0)
        {
            return false;
        }

        JsonElement? primary = null;
        foreach (var span in spans.EnumerateArray())
        {
            if (span.TryGetProperty("is_primary", out var flag) && flag.ValueKind == JsonValueKind.True)
            {
                primary = span;
                break;
            }

            primary ??= span;
        }

        if (primary is not { } chosen)
        {
            return false;
        }

        fileName = chosen.TryGetProperty("file_name", out var file) ? file.GetString() ?? string.Empty : string.Empty;
        if (fileName.Length == 0)
        {
            return false;
        }

        lineNumber = chosen.TryGetProperty("line_start", out var line) ? line.GetInt32() : 1;
        column = chosen.TryGetProperty("column_start", out var col) ? col.GetInt32() : null;
        return true;
    }

    private static string ResolvePath(string fileName, string? crateDirectory)
    {
        if (Path.IsPathRooted(fileName) || crateDirectory is null)
        {
            return fileName;
        }

        return Path.Combine(crateDirectory, fileName);
    }

    private static string? NullIfEmpty(string value) => value.Length == 0 ? null : value;

    private static string FirstLine(string text) => text.Split('\n', 2)[0].Trim();

    [GeneratedRegex(@"clippy(?:-driver)?\s+(\S+)")]
    private static partial Regex VersionLine();
}
