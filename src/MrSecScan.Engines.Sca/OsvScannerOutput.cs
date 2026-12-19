using System.Globalization;
using System.Text.Json;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;

namespace MrSecScan.Engines.Sca;

/// <summary>Parses OSV-Scanner's JSON output (<c>--format json --all-packages</c>) into components and findings.</summary>
public static class OsvScannerOutput
{
    public static (IReadOnlyList<Component> Components, IReadOnlyList<RawFinding> Findings) Parse(string json, ScanContext context, KevCatalog kev)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(kev);
        using var document = JsonDocument.Parse(json);
        var components = new List<Component>();
        var findings = new List<RawFinding>();
        if (!document.RootElement.TryGetProperty("results", out var results) || results.ValueKind != JsonValueKind.Array)
        {
            return (components, findings);
        }

        foreach (var result in results.EnumerateArray())
        {
            var source = result.TryGetProperty("source", out var s) && s.TryGetProperty("path", out var p) ? context.Relativise(p.GetString() ?? string.Empty) : string.Empty;
            if (!result.TryGetProperty("packages", out var packages))
            {
                continue;
            }

            foreach (var entry in packages.EnumerateArray())
            {
                var component = ReadComponent(entry, source);
                if (component is null)
                {
                    continue;
                }

                components.Add(component);
                findings.AddRange(ReadFindings(entry, component, kev));
            }
        }

        return (components, findings);
    }

    private static Component? ReadComponent(JsonElement entry, string source)
    {
        if (!entry.TryGetProperty("package", out var package))
        {
            return null;
        }

        var fullName = Str(package, "name");
        var version = Str(package, "version");
        var ecosystem = Str(package, "ecosystem");
        if (string.IsNullOrEmpty(fullName))
        {
            return null;
        }

        var purl = Str(package, "purl");
        if (string.IsNullOrEmpty(purl))
        {
            purl = $"pkg:generic/{Uri.EscapeDataString(fullName)}@{Uri.EscapeDataString(version)}";
        }

        string? group = null;
        var name = fullName;
        if (ecosystem == "Maven" && fullName.Contains(':', StringComparison.Ordinal))
        {
            var parts = fullName.Split(':', 2);
            group = parts[0];
            name = parts[1];
        }

        var groups = entry.TryGetProperty("dependency_groups", out var g) && g.ValueKind == JsonValueKind.Array
            ? g.EnumerateArray().Select(x => x.GetString()).OfType<string>().ToList()
            : [];
        var licences = entry.TryGetProperty("licenses", out var l) && l.ValueKind == JsonValueKind.Array
            ? l.EnumerateArray().Select(x => x.GetString()).OfType<string>().Where(x => x != "UNKNOWN").ToList()
            : [];

        return new Component(purl, ecosystem, group, name, version, source, groups, licences);
    }

    /// <summary>One finding per OSV "group" (an advisory and its aliases), so GHSA and CVE duplicates collapse.</summary>
    private static IEnumerable<RawFinding> ReadFindings(JsonElement entry, Component component, KevCatalog kev)
    {
        if (!entry.TryGetProperty("vulnerabilities", out var vulnerabilities) || vulnerabilities.GetArrayLength() == 0)
        {
            yield break;
        }

        var byId = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var vulnerability in vulnerabilities.EnumerateArray())
        {
            byId[Str(vulnerability, "id")] = vulnerability;
        }

        var groups = entry.TryGetProperty("groups", out var g) && g.GetArrayLength() > 0
            ? g.EnumerateArray().Select(x => (Ids: Strings(x, "ids"), Aliases: Strings(x, "aliases"), Max: Str(x, "max_severity"))).ToList()
            : byId.Keys.Select(id => (Ids: new List<string> { id }, Aliases: new List<string>(), Max: string.Empty)).ToList();

        foreach (var group in groups)
        {
            var members = group.Ids.Where(byId.ContainsKey).Select(id => byId[id]).ToList();
            if (members.Count == 0)
            {
                continue;
            }

            var primary = group.Ids[0];
            var aliases = group.Aliases.Concat(members.SelectMany(m => Strings(m, "aliases")))
                .Append(primary).Distinct(StringComparer.Ordinal).Where(a => a != primary).Order(StringComparer.Ordinal).ToList();
            var allIds = aliases.Append(primary).ToList();
            var cwes = members.SelectMany(Cwes).Distinct(StringComparer.Ordinal).ToList();
            var fixedVersions = members.SelectMany(FixedVersions).Distinct(StringComparer.Ordinal).ToList();
            double? score = double.TryParse(group.Max, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed) ? parsed : null;
            var knownExploited = kev.Contains(allIds);

            var severity = score is { } value ? FromCvss(value) : members.Select(m => FromLabel(DatabaseSeverity(m))).Max();
            if (knownExploited)
            {
                severity = severity.Raise();
            }

            var summary = members.Select(m => Str(m, "summary")).FirstOrDefault(x => x.Length > 0) ?? primary;
            var fix = fixedVersions.Count > 0 ? $" Fixed in {string.Join(", ", fixedVersions)}." : " No fixed version published.";
            var message = $"{component.Group}{(component.Group is null ? string.Empty : ":")}{component.Name} {component.Version}: {summary}.{fix}";

            yield return new RawFinding(
                "osv-scanner",
                primary,
                message.Replace("..", ".", StringComparison.Ordinal),
                severity,
                new SourceLocation(component.SourcePath, 1),
                cwes,
                FindingKind.DependencyVulnerability,
                new DependencyDetails(component.Purl, aliases, score, fixedVersions, knownExploited));
        }
    }

    /// <summary>CVSS base score bands from docs/data-model.md.</summary>
    public static Severity FromCvss(double score) => score switch
    {
        >= 9.0 => Severity.Critical,
        >= 7.0 => Severity.High,
        >= 4.0 => Severity.Medium,
        > 0 => Severity.Low,
        _ => Severity.Info,
    };

    /// <summary>GitHub advisory labels (CRITICAL, HIGH, MODERATE, LOW).</summary>
    public static Severity FromLabel(string label) => label.ToUpperInvariant() switch
    {
        "CRITICAL" => Severity.Critical,
        "HIGH" => Severity.High,
        "MODERATE" or "MEDIUM" => Severity.Medium,
        "LOW" => Severity.Low,
        _ => Severity.Medium,
    };

    private static string DatabaseSeverity(JsonElement vulnerability) =>
        vulnerability.TryGetProperty("database_specific", out var db) ? Str(db, "severity") : string.Empty;

    private static IEnumerable<string> Cwes(JsonElement vulnerability) =>
        vulnerability.TryGetProperty("database_specific", out var db) ? Strings(db, "cwe_ids") : [];

    private static IEnumerable<string> FixedVersions(JsonElement vulnerability)
    {
        if (!vulnerability.TryGetProperty("affected", out var affected))
        {
            yield break;
        }

        foreach (var a in affected.EnumerateArray())
        {
            if (!a.TryGetProperty("ranges", out var ranges))
            {
                continue;
            }

            foreach (var range in ranges.EnumerateArray())
            {
                if (!range.TryGetProperty("events", out var events))
                {
                    continue;
                }

                foreach (var e in events.EnumerateArray())
                {
                    if (e.TryGetProperty("fixed", out var f) && f.GetString() is { } version)
                    {
                        yield return version;
                    }
                }
            }
        }
    }

    private static string Str(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty
            : string.Empty;

    private static List<string> Strings(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Array
            ? value.EnumerateArray().Select(x => x.GetString()).OfType<string>().ToList()
            : [];
}
