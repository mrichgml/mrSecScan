using System.Text.Json;
using System.Text.Json.Nodes;
using MrSecScan.Core.Model;

namespace MrSecScan.Core.Sbom;

/// <summary>
/// Writes a CycloneDX 1.6 JSON SBOM from scan results: components plus a vulnerabilities section
/// for known vulnerabilities in those components. See docs/data-model.md and ADR 0003.
/// </summary>
public static class CycloneDxWriter
{
    public const string SpecVersion = "1.6";
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static string Write(ScanResult result, string toolVersion, string? productName = null, Guid? serialNumber = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        var rootName = productName ?? new DirectoryInfo(result.Root).Name;
        const string rootRef = "root-component";

        var components = new JsonArray();
        foreach (var component in result.Components)
        {
            components.Add(BuildComponent(component));
        }

        var bom = new JsonObject
        {
            ["$schema"] = "http://cyclonedx.org/schema/bom-1.6.schema.json",
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = SpecVersion,
            ["serialNumber"] = "urn:uuid:" + (serialNumber ?? Guid.NewGuid()).ToString(),
            ["version"] = 1,
            ["metadata"] = new JsonObject
            {
                ["timestamp"] = result.FinishedAt.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture),
                ["tools"] = new JsonObject
                {
                    ["components"] = new JsonArray
                    {
                        new JsonObject { ["type"] = "application", ["name"] = "mrSecScan", ["version"] = toolVersion },
                    },
                },
                ["authors"] = new JsonArray { new JsonObject { ["name"] = "mrSecScan (automated)" } },
                ["component"] = new JsonObject { ["type"] = "application", ["bom-ref"] = rootRef, ["name"] = rootName },
                ["properties"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["name"] = "mrsecscan:dependencyGraph",
                        ["value"] = result.Graph.IsPresent ? "present" : "not-available",
                    },
                },
            },
            ["components"] = components,
        };

        if (result.Graph.IsPresent)
        {
            bom["dependencies"] = BuildDependencies(result);
        }

        var vulnerabilities = BuildVulnerabilities(result);
        if (vulnerabilities.Count > 0)
        {
            bom["vulnerabilities"] = vulnerabilities;
        }

        return bom.ToJsonString(Options);
    }

    private static JsonObject BuildComponent(Component component)
    {
        var node = new JsonObject
        {
            ["type"] = "library",
            ["bom-ref"] = component.Purl,
            ["name"] = component.Name,
            ["version"] = component.Version,
            ["purl"] = component.Purl,
        };
        if (component.Group is not null)
        {
            node["group"] = component.Group;
        }

        if (component.Licences.Count > 0)
        {
            var licences = new JsonArray();
            foreach (var licence in component.Licences)
            {
                licences.Add(licence.Contains(' ', StringComparison.Ordinal)
                    ? new JsonObject { ["expression"] = licence }
                    : new JsonObject { ["license"] = new JsonObject { ["id"] = licence } });
            }

            node["licenses"] = licences;
        }

        if (component.DependencyGroups.Contains("dev") || component.DependencyGroups.Contains("test"))
        {
            node["scope"] = "excluded";
        }

        var properties = new JsonArray
        {
            new JsonObject { ["name"] = "mrsecscan:ecosystem", ["value"] = component.Ecosystem },
            new JsonObject { ["name"] = "mrsecscan:sourceFile", ["value"] = component.SourcePath },
        };
        if (component.DependencyGroups.Count > 0)
        {
            properties.Add(new JsonObject { ["name"] = "mrsecscan:dependencyGroups", ["value"] = string.Join(',', component.DependencyGroups) });
        }

        node["properties"] = properties;
        return node;
    }

    private static JsonArray BuildDependencies(ScanResult result)
    {
        var map = SbomGraph.DependsOn(result.Graph, result.Components);
        var array = new JsonArray();
        foreach (var reference in map.Keys.OrderBy(k => k == DependencyGraph.RootRef ? "" : k, StringComparer.Ordinal))
        {
            var dependsOn = new JsonArray();
            foreach (var child in map[reference])
            {
                dependsOn.Add(child);
            }

            array.Add(new JsonObject
            {
                ["ref"] = reference,
                ["dependsOn"] = dependsOn,
            });
        }

        return array;
    }

    private static JsonArray BuildVulnerabilities(ScanResult result)
    {
        var array = new JsonArray();
        var byAdvisory = result.Findings
            .Where(f => f.Raw.Kind == FindingKind.DependencyVulnerability && f.Raw.Dependency is not null)
            .GroupBy(f => f.Raw.RuleId, StringComparer.Ordinal)
            .OrderBy(g => g.Key, StringComparer.Ordinal);

        foreach (var advisory in byAdvisory)
        {
            var first = advisory.First().Raw;
            var dependency = first.Dependency!;
            var rating = new JsonObject { ["severity"] = first.Severity.ToWireName() };
            if (dependency.CvssScore is { } score)
            {
                rating["score"] = score;
                rating["method"] = "CVSSv3";
            }

            var affects = new JsonArray();
            foreach (var purl in advisory.Select(f => f.Raw.Dependency!.Purl).Distinct(StringComparer.Ordinal))
            {
                affects.Add(new JsonObject { ["ref"] = purl });
            }

            var vulnerability = new JsonObject
            {
                ["bom-ref"] = "vuln-" + advisory.Key,
                ["id"] = advisory.Key,
                ["source"] = new JsonObject { ["name"] = "OSV", ["url"] = "https://osv.dev/vulnerability/" + advisory.Key },
                ["ratings"] = new JsonArray { rating },
                ["description"] = first.Message,
                ["affects"] = affects,
            };

            var cwes = new JsonArray();
            foreach (var cwe in first.Cwes)
            {
                if (int.TryParse(cwe.AsSpan(4), System.Globalization.CultureInfo.InvariantCulture, out var number))
                {
                    cwes.Add(number);
                }
            }

            if (cwes.Count > 0)
            {
                vulnerability["cwes"] = cwes;
            }

            if (dependency.Aliases.Count > 0)
            {
                var references = new JsonArray();
                foreach (var alias in dependency.Aliases)
                {
                    references.Add(new JsonObject { ["id"] = alias, ["source"] = new JsonObject { ["name"] = alias.StartsWith("CVE-", StringComparison.Ordinal) ? "NVD" : "OSV" } });
                }

                vulnerability["references"] = references;
            }

            if (dependency.FixedVersions.Count > 0)
            {
                vulnerability["recommendation"] = "Upgrade to " + string.Join(" or ", dependency.FixedVersions) + ".";
            }

            if (dependency.KnownExploited)
            {
                vulnerability["properties"] = new JsonArray { new JsonObject { ["name"] = "mrsecscan:cisaKev", ["value"] = "true" } };
            }

            array.Add(vulnerability);
        }

        return array;
    }
}
