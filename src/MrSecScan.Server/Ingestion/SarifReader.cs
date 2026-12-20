using System.Text.Json;

namespace MrSecScan.Server.Ingestion;

/// <summary>One result from an uploaded mrSecScan SARIF file.</summary>
public sealed record UploadedFinding(
    string Fingerprint,
    string Kind,
    string Engine,
    string RuleId,
    string Title,
    string Severity,
    string Path,
    int Line,
    IReadOnlyList<string> Cwes,
    string? Purl,
    IReadOnlyList<string>? Aliases = null,
    IReadOnlyList<string>? FixedVersions = null,
    bool KnownExploited = false);

public sealed record UploadedScan(IReadOnlyList<string> Engines, IReadOnlyList<UploadedFinding> Findings);

/// <summary>
/// Reads SARIF produced by the mrSecScan CLI. Results must carry the <c>mrSecScan/v1</c> fingerprint;
/// SARIF from other tools should be converted by the CLI first.
/// </summary>
public static class SarifReader
{
    public const string FingerprintKey = "mrSecScan/v1";
    private static readonly HashSet<string> Severities = ["critical", "high", "medium", "low", "info"];
    private static readonly HashSet<string> Kinds = ["sast", "dependency_vuln", "licence"];

    public static UploadedScan Read(string sarif)
    {
        using var document = JsonDocument.Parse(sarif);
        if (!document.RootElement.TryGetProperty("version", out var version) || version.GetString() != "2.1.0")
        {
            throw new FormatException("Only SARIF 2.1.0 is supported.");
        }

        var engines = new List<string>();
        var findings = new List<UploadedFinding>();
        foreach (var run in document.RootElement.GetProperty("runs").EnumerateArray())
        {
            var engine = run.GetProperty("tool").GetProperty("driver").GetProperty("name").GetString() ?? "unknown";
            engines.Add(engine);
            if (!run.TryGetProperty("results", out var results))
            {
                continue;
            }

            foreach (var result in results.EnumerateArray())
            {
                findings.Add(ReadResult(result, engine));
            }
        }

        return new UploadedScan(engines.Distinct(StringComparer.Ordinal).ToList(), findings);
    }

    private static UploadedFinding ReadResult(JsonElement result, string engine)
    {
        var fingerprint = result.TryGetProperty("partialFingerprints", out var fps) && fps.TryGetProperty(FingerprintKey, out var fp)
            ? fp.GetString()
            : null;
        if (fingerprint is null || fingerprint.Length != 64)
        {
            throw new FormatException($"Result without a valid '{FingerprintKey}' fingerprint. Upload SARIF produced by the mrSecScan CLI.");
        }

        var props = result.TryGetProperty("properties", out var p) ? p : default;
        string Prop(string name, string fallback) =>
            props.ValueKind == JsonValueKind.Object && props.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? fallback : fallback;

        var severity = Prop("severity", "medium");
        var kind = Prop("kind", "sast");
        if (!Severities.Contains(severity) || !Kinds.Contains(kind))
        {
            throw new FormatException($"Unknown severity '{severity}' or kind '{kind}'.");
        }

        var cwes = props.ValueKind == JsonValueKind.Object && props.TryGetProperty("cwe", out var c) && c.ValueKind == JsonValueKind.Array
            ? c.EnumerateArray().Select(x => x.GetString()).OfType<string>().ToList()
            : [];

        List<string> Strings(string name) =>
            props.ValueKind == JsonValueKind.Object && props.TryGetProperty(name, out var a) && a.ValueKind == JsonValueKind.Array
                ? a.EnumerateArray().Select(x => x.GetString()).OfType<string>().ToList()
                : [];

        var physical = result.GetProperty("locations")[0].GetProperty("physicalLocation");
        var path = physical.GetProperty("artifactLocation").GetProperty("uri").GetString() ?? string.Empty;
        var line = physical.TryGetProperty("region", out var region) && region.TryGetProperty("startLine", out var sl) ? sl.GetInt32() : 1;
        var title = result.GetProperty("message").GetProperty("text").GetString() ?? string.Empty;

        return new UploadedFinding(
            fingerprint,
            kind,
            Prop("engine", engine),
            result.GetProperty("ruleId").GetString() ?? "unknown",
            title.Length > 2000 ? title[..2000] : title,
            severity,
            path,
            line,
            cwes,
            props.ValueKind == JsonValueKind.Object && props.TryGetProperty("purl", out var purl) ? purl.GetString() : null,
            Strings("aliases"),
            Strings("fixedVersions"),
            props.ValueKind == JsonValueKind.Object && props.TryGetProperty("knownExploited", out var exploited) && exploited.ValueKind == JsonValueKind.True);
    }
}
