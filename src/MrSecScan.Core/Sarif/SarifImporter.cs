using System.Globalization;
using System.Text.Json;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;

namespace MrSecScan.Core.Sarif;

/// <summary>Rule metadata read from a SARIF run.</summary>
public sealed record SarifRule(string Id, IReadOnlyList<string> Tags, string? Category, IReadOnlyList<string> Cwes)
{
    public bool HasTag(string tag) => Tags.Contains(tag, StringComparer.OrdinalIgnoreCase)
        || string.Equals(Category, tag, StringComparison.OrdinalIgnoreCase);
}

/// <param name="Engine">Engine name to stamp on findings.</param>
/// <param name="Include">Which rules to keep.</param>
/// <param name="FallbackCwes">CWEs for rules whose SARIF metadata has none.</param>
/// <param name="FallbackCweList">Optional per-rule CWE list when a rule can map to more than one CWE, or when the rule is missing from the SARIF rule table.</param>
public sealed record SarifImportOptions(
    string Engine,
    Func<SarifRule, bool> Include,
    IReadOnlyDictionary<string, string>? FallbackCwes = null,
    Func<string, IReadOnlyList<string>>? FallbackCweList = null);

public sealed record SarifImportResult(string? ToolVersion, IReadOnlyList<RawFinding> Findings);

/// <summary>
/// Converts SARIF 2.1.0 produced by any engine into mrSecScan findings. Resolves uriBaseId through
/// originalUriBaseIds, reads CWE from rule relationships to the CWE taxonomy, and maps levels to severity.
/// </summary>
public static class SarifImporter
{
    public static SarifImportResult Import(string sarif, ScanContext context, SarifImportOptions options)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(options);
        using var document = JsonDocument.Parse(sarif);
        string? version = null;
        var findings = new List<RawFinding>();

        foreach (var run in document.RootElement.GetProperty("runs").EnumerateArray())
        {
            var driver = run.GetProperty("tool").GetProperty("driver");
            version ??= driver.TryGetProperty("version", out var v) ? v.GetString() : null;
            var rules = ReadRules(driver, options);
            var bases = ReadUriBases(run);
            if (!run.TryGetProperty("results", out var results))
            {
                continue;
            }

            foreach (var result in results.EnumerateArray())
            {
                var rule = ResolveRule(result, rules, options);
                if (rule is null || !options.Include(rule))
                {
                    continue;
                }

                if (result.TryGetProperty("suppressions", out var s) && s.GetArrayLength() > 0)
                {
                    continue;
                }

                if (!TryGetLocation(result, bases, context, out var location))
                {
                    continue;
                }

                var level = result.TryGetProperty("level", out var l) ? l.GetString() : "warning";
                var message = result.TryGetProperty("message", out var m) && m.TryGetProperty("text", out var t) ? t.GetString() ?? string.Empty : string.Empty;
                var severity = CweSeverity.ApplyFloor(MapLevel(level), rule.Cwes);
                findings.Add(new RawFinding(options.Engine, rule.Id, message.Trim(), severity, location, rule.Cwes));
            }
        }

        return new SarifImportResult(version, findings);
    }

    public static Severity MapLevel(string? level) => level switch
    {
        "error" => Severity.High,
        "warning" => Severity.Medium,
        _ => Severity.Low,
    };

    private static List<SarifRule> ReadRules(JsonElement driver, SarifImportOptions options)
    {
        var rules = new List<SarifRule>();
        if (!driver.TryGetProperty("rules", out var array))
        {
            return rules;
        }

        foreach (var rule in array.EnumerateArray())
        {
            var id = rule.GetProperty("id").GetString() ?? string.Empty;
            var tags = new List<string>();
            string? category = null;
            if (rule.TryGetProperty("properties", out var props))
            {
                if (props.TryGetProperty("tags", out var tagArray) && tagArray.ValueKind == JsonValueKind.Array)
                {
                    tags.AddRange(tagArray.EnumerateArray().Select(x => x.GetString()).OfType<string>());
                }

                if (props.TryGetProperty("category", out var c))
                {
                    category = c.GetString();
                }
            }

            var cwes = new List<string>();
            if (rule.TryGetProperty("relationships", out var relationships))
            {
                foreach (var relationship in relationships.EnumerateArray())
                {
                    if (relationship.TryGetProperty("target", out var target)
                        && target.TryGetProperty("toolComponent", out var component)
                        && component.TryGetProperty("name", out var name)
                        && string.Equals(name.GetString(), "CWE", StringComparison.OrdinalIgnoreCase)
                        && target.TryGetProperty("id", out var cweId)
                        && int.TryParse(cweId.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var number))
                    {
                        cwes.Add(CweSeverity.Format(number));
                    }
                }
            }

            if (cwes.Count == 0)
            {
                cwes.AddRange(FallbackCwes(id, options));
            }

            rules.Add(new SarifRule(id, tags, category, cwes));
        }

        return rules;
    }

    private static SarifRule? ResolveRule(JsonElement result, List<SarifRule> rules, SarifImportOptions options)
    {
        if (result.TryGetProperty("ruleIndex", out var index) && index.TryGetInt32(out var i) && i >= 0 && i < rules.Count)
        {
            return rules[i];
        }

        var id = result.TryGetProperty("ruleId", out var r) ? r.GetString() : null;
        if (id is null)
        {
            return null;
        }

        return rules.Find(x => x.Id == id) ?? new SarifRule(id, [], null, FallbackCwes(id, options));
    }

    private static IReadOnlyList<string> FallbackCwes(string ruleId, SarifImportOptions options)
    {
        if (options.FallbackCweList?.Invoke(ruleId) is { Count: > 0 } listed)
        {
            return listed;
        }

        return options.FallbackCwes is not null && options.FallbackCwes.TryGetValue(ruleId, out var fallback)
            ? [fallback]
            : [];
    }

    private static Dictionary<string, string> ReadUriBases(JsonElement run)
    {
        var bases = new Dictionary<string, string>(StringComparer.Ordinal);
        if (run.TryGetProperty("originalUriBaseIds", out var originals))
        {
            foreach (var entry in originals.EnumerateObject())
            {
                if (entry.Value.TryGetProperty("uri", out var uri) && uri.GetString() is { } value)
                {
                    bases[entry.Name] = ToLocalPath(value);
                }
            }
        }

        return bases;
    }

    private static bool TryGetLocation(JsonElement result, Dictionary<string, string> bases, ScanContext context, out SourceLocation location)
    {
        location = null!;
        if (!result.TryGetProperty("locations", out var locations) || locations.GetArrayLength() == 0)
        {
            return false;
        }

        var first = locations[0];
        if (!first.TryGetProperty("physicalLocation", out var physical)
            || !physical.TryGetProperty("artifactLocation", out var artifact)
            || !artifact.TryGetProperty("uri", out var uriElement)
            || uriElement.GetString() is not { } uri)
        {
            return false;
        }

        var path = ToLocalPath(uri);
        if (!Path.IsPathRooted(path) && artifact.TryGetProperty("uriBaseId", out var baseId)
            && baseId.GetString() is { } key && bases.TryGetValue(key, out var basePath))
        {
            path = Path.Combine(basePath, path);
        }

        var line = 1;
        int? column = null;
        if (physical.TryGetProperty("region", out var region))
        {
            if (region.TryGetProperty("startLine", out var sl))
            {
                line = sl.GetInt32();
            }

            if (region.TryGetProperty("startColumn", out var sc))
            {
                column = sc.GetInt32();
            }
        }

        string? logical = null;
        if (first.TryGetProperty("logicalLocations", out var logicals) && logicals.GetArrayLength() > 0
            && logicals[0].TryGetProperty("fullyQualifiedName", out var fqn))
        {
            logical = fqn.GetString();
        }

        location = new SourceLocation(context.Relativise(path), line, column, logical);
        return true;
    }

    /// <summary>Accepts file URIs (including the single-slash "file:/x" form) and plain relative paths.</summary>
    private static string ToLocalPath(string uri)
    {
        if (uri.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            var normalised = uri.StartsWith("file:///", StringComparison.OrdinalIgnoreCase) || uri.StartsWith("file://", StringComparison.OrdinalIgnoreCase)
                ? uri
                : "file://" + uri["file:".Length..];
            if (Uri.TryCreate(normalised, UriKind.Absolute, out var parsed))
            {
                return parsed.LocalPath;
            }
        }

        return Uri.UnescapeDataString(uri).Replace('/', Path.DirectorySeparatorChar);
    }
}
