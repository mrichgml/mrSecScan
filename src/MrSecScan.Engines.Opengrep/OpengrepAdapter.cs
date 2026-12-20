using System.Diagnostics;
using System.Text.Json;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;

namespace MrSecScan.Engines.Opengrep;

/// <summary>
/// Opengrep (LGPL-2.1, a community fork of Semgrep CE) with mrSecScan's own rule pack in <c>rules/opengrep</c>
/// (Apache-2.0). Covers patterns the other engines miss (see ADR 0010). Semgrep Registry rules are not used:
/// they are under the Semgrep Rules License, which is not open source.
/// </summary>
public sealed class OpengrepAdapter(IProcessRunner runner, string? rulesDirectory = null) : IEngineAdapter
{
    /// <summary>Overrides the rule directory (e.g. to add an organisation's own rules).</summary>
    public const string RulesVariable = "MRSECSCAN_OPENGREP_RULES";

    private const string RulePrefix = "mrsecscan.";

    private static readonly string[] ExcludedDirectories = ["bin", "obj", "target", "node_modules", ".gradle", ".git"];

    public string Name => "opengrep";

    public IReadOnlyCollection<string> Languages { get; } = ["csharp", "java", "cpp", "c", "rust", "secrets"];

    public string RulesDirectory { get; } = rulesDirectory
        ?? Environment.GetEnvironmentVariable(RulesVariable)
        ?? Path.Combine(AppContext.BaseDirectory, "rules", "opengrep");

    public bool IsAvailable() => runner.FindExecutable("opengrep") is not null && Directory.Exists(RulesDirectory);

    public async Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var stopwatch = Stopwatch.StartNew();
        if (!Directory.Exists(RulesDirectory))
        {
            return new EngineRun(Name, null, [], [$"Opengrep rules not found at {RulesDirectory}; set {RulesVariable}."], stopwatch.Elapsed);
        }

        var executable = runner.FindExecutable("opengrep") ?? "opengrep";
        var version = (await runner.RunAsync(executable, ["--version"], context.Root, cancellationToken).ConfigureAwait(false)).StandardOutput.Trim();
        var output = Path.Combine(Path.GetTempPath(), "mrsecscan-opengrep-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var result = await runner.RunAsync(executable, BuildArguments(RulesDirectory, output), context.Root, cancellationToken).ConfigureAwait(false);
            var warnings = new List<string>();

            // 0 = no findings or findings without --error; 1 = findings with --error. Anything else is a failure.
            if (result.ExitCode is not (0 or 1))
            {
                warnings.Add($"opengrep exited with code {result.ExitCode}: {FirstLine(result.StandardError)}");
            }

            if (!File.Exists(output))
            {
                warnings.Add("opengrep produced no report.");
                return new EngineRun(Name, NullIfEmpty(version), [], warnings, stopwatch.Elapsed);
            }

            var parsed = Parse(await File.ReadAllTextAsync(output, cancellationToken).ConfigureAwait(false), context);
            warnings.AddRange(parsed.Warnings);
            return new EngineRun(Name, NullIfEmpty(version), parsed.Findings, warnings, stopwatch.Elapsed);
        }
        finally
        {
            File.Delete(output);
        }
    }

    internal static IReadOnlyList<string> BuildArguments(string rulesDirectory, string outputFile)
    {
        var args = new List<string> { "scan", "--config", rulesDirectory, "--json", "--output", outputFile, "--quiet" };
        foreach (var directory in ExcludedDirectories)
        {
            args.Add("--exclude");
            args.Add(directory);
        }

        args.Add(".");
        return args;
    }

    internal static (IReadOnlyList<RawFinding> Findings, IReadOnlyList<string> Warnings) Parse(string json, ScanContext context)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        var findings = new List<RawFinding>();
        if (root.TryGetProperty("results", out var results))
        {
            foreach (var result in results.EnumerateArray())
            {
                var checkId = result.GetProperty("check_id").GetString() ?? "unknown";
                var extra = result.GetProperty("extra");
                var metadata = extra.TryGetProperty("metadata", out var m) ? m : default;
                findings.Add(new RawFinding(
                    "opengrep",
                    RuleId(checkId),
                    (extra.TryGetProperty("message", out var message) ? message.GetString() : null)?.Trim() ?? RuleId(checkId),
                    MapSeverity(Text(metadata, "mrsecscan-severity"), extra.TryGetProperty("severity", out var s) ? s.GetString() : null),
                    new SourceLocation(
                        context.Relativise(result.GetProperty("path").GetString() ?? string.Empty),
                        result.GetProperty("start").GetProperty("line").GetInt32(),
                        result.GetProperty("start").TryGetProperty("col", out var col) ? col.GetInt32() : null),
                    Cwes(metadata)));
            }
        }

        var warnings = new List<string>();
        if (root.TryGetProperty("errors", out var errors) && errors.GetArrayLength() > 0)
        {
            var first = errors[0];
            var detail = first.TryGetProperty("message", out var msg) ? msg.GetString() : first.ToString();
            warnings.Add($"opengrep reported {errors.GetArrayLength()} error(s), e.g. {FirstLine(detail ?? string.Empty)}");
        }

        return (findings, warnings);
    }

    /// <summary>Opengrep prefixes rule ids with the config sub-directory (e.g. "csharp.mrsecscan.csharp.x"); keep our id only.</summary>
    internal static string RuleId(string checkId)
    {
        var index = checkId.LastIndexOf(RulePrefix, StringComparison.Ordinal);
        return index >= 0 ? checkId[index..] : checkId;
    }

    internal static Severity MapSeverity(string? declared, string? level)
    {
        if (SeverityExtensions.TryParse(declared, out var severity))
        {
            return severity;
        }

        return level switch
        {
            "ERROR" or "CRITICAL" or "HIGH" => Severity.High,
            "WARNING" or "MEDIUM" => Severity.Medium,
            "INFO" or "LOW" => Severity.Low,
            _ => Severity.Medium,
        };
    }

    private static List<string> Cwes(JsonElement metadata)
    {
        if (metadata.ValueKind != JsonValueKind.Object || !metadata.TryGetProperty("cwe", out var cwe))
        {
            return [];
        }

        IEnumerable<string?> values = cwe.ValueKind == JsonValueKind.Array ? cwe.EnumerateArray().Select(c => c.GetString()) : [cwe.GetString()];

        // Accept "CWE-79" and "CWE-79: Improper Neutralization ..." forms.
        return values.OfType<string>()
            .Select(v => v.Split(':', 2)[0].Trim())
            .Where(v => v.StartsWith("CWE-", StringComparison.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .ToList();
    }

    private static string? Text(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string? NullIfEmpty(string value) => value.Length == 0 ? null : value;

    private static string FirstLine(string text) => text.Split('\n', 2)[0].Trim();
}
