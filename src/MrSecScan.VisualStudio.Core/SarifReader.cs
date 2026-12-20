using System.Text.Json;

namespace MrSecScan.VisualStudio.Core;

/// <summary>
/// Reads SARIF 2.1.0 as written by <c>mrsecscan scan</c>. Results from other tools are accepted too: without the
/// mrSecScan properties the severity falls back to the result level and the fingerprint to rule, path and line.
/// </summary>
public static class SarifReader
{
    public const string FingerprintKey = "mrSecScan/v1";

    /// <param name="json">The SARIF document.</param>
    /// <param name="repositoryRoot">Used to make absolute <c>file:</c> URIs relative, so paths match the server's.</param>
    public static IReadOnlyList<Finding> Read(string json, string? repositoryRoot = null)
    {
        using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 128 });
        var findings = new List<Finding>();
        foreach (var run in document.RootElement.Array("runs"))
        {
            var engine = run.Obj("tool")?.Obj("driver")?.Str("name") ?? "unknown";
            var baseUris = run.Obj("originalUriBaseIds");
            foreach (var result in run.Array("results"))
            {
                findings.Add(ToFinding(result, engine, baseUris, repositoryRoot));
            }
        }

        return findings
            .OrderBy(f => f.Severity)
            .ThenBy(f => f.Path, StringComparer.Ordinal)
            .ThenBy(f => f.Line)
            .ToList();
    }

    private static Finding ToFinding(JsonElement result, string engine, JsonElement? baseUris, string? repositoryRoot)
    {
        var properties = result.Obj("properties");
        var physical = result.Array("locations").Select(l => l.Obj("physicalLocation")).FirstOrDefault();
        var artifact = physical?.Obj("artifactLocation");
        var region = physical?.Obj("region");
        var path = artifact is { } a ? ResolvePath(a, baseUris, repositoryRoot) ?? "" : "";
        var line = Math.Max(1, region.Int("startLine") ?? 1);
        var ruleId = result.Str("ruleId") ?? "unknown";
        var severityName = properties.Str("severity");
        var severity = severityName is null ? SeverityNames.FromSarifLevel(result.Str("level")) : SeverityNames.FromWire(severityName);
        var fingerprint = result.Obj("partialFingerprints").Str(FingerprintKey) ?? $"{engine}:{ruleId}:{path}:{line}";
        return new Finding
        {
            Fingerprint = fingerprint,
            Engine = properties.Str("engine") ?? engine,
            RuleId = ruleId,
            Title = result.Obj("message").Str("text") ?? ruleId,
            Severity = severity,
            State = TriageStates.New,
            Kind = properties.Str("kind") ?? "sast",
            Path = path,
            Line = line,
            Column = region.Int("startColumn"),
            Cwes = properties.Strings("cwe"),
            Purl = properties.Str("purl"),
            FixedVersions = properties.Strings("fixedVersions"),
        };
    }

    private static string? ResolvePath(JsonElement artifact, JsonElement? baseUris, string? repositoryRoot)
    {
        var uri = artifact.Str("uri");
        if (uri is null)
        {
            return null;
        }

        var baseId = artifact.Str("uriBaseId");
        string? absolute = null;
        if (uri.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            absolute = uri;
        }
        else if (baseId is not null && baseUris?.Obj(baseId).Str("uri") is { } baseUri)
        {
            absolute = baseUri.TrimEnd('/') + "/" + uri;
        }

        var relative = uri.Replace('\\', '/');
        relative = relative.StartsWith("./", StringComparison.Ordinal) ? relative[2..] : relative;
        if (absolute is null || repositoryRoot is null)
        {
            return relative;
        }

        try
        {
            var file = System.IO.Path.GetFullPath(new Uri(absolute).LocalPath);
            var root = System.IO.Path.GetFullPath(repositoryRoot);
            var fromRoot = System.IO.Path.GetRelativePath(root, file);
            return fromRoot.StartsWith("..", StringComparison.Ordinal) || System.IO.Path.IsPathRooted(fromRoot)
                ? relative
                : fromRoot.Replace('\\', '/');
        }
        catch (UriFormatException)
        {
            return relative;
        }
    }
}
