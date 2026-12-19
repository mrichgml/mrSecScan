using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace MrSecScan.Server.Vex;

/// <summary>Writes a standalone CycloneDX 1.6 VEX document (a BOM with components and vulnerabilities).</summary>
public static class CycloneDxVexWriter
{
    public const string MediaType = "application/vnd.cyclonedx+json; version=1.6";
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static string Write(VexInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var product = new JsonObject
        {
            ["type"] = "application",
            ["bom-ref"] = "product",
            ["name"] = input.Project.Name,
        };
        if (input.ProductVersion is not null)
        {
            product["version"] = input.ProductVersion;
        }

        var components = new JsonArray();
        foreach (var purl in input.Findings.Select(f => f.Purl!).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            var (name, version) = Purls.NameAndVersion(purl);
            var component = new JsonObject { ["type"] = "library", ["bom-ref"] = purl, ["name"] = name, ["purl"] = purl };
            if (version is not null)
            {
                component["version"] = version;
            }

            components.Add(component);
        }

        var vulnerabilities = new JsonArray();
        foreach (var finding in input.Findings.OrderBy(f => f.RuleId, StringComparer.Ordinal).ThenBy(f => f.Purl, StringComparer.Ordinal))
        {
            var decision = VexDecision.For(finding);
            var analysis = new JsonObject { ["state"] = decision.CdxState };
            if (decision.CdxJustification is not null)
            {
                analysis["justification"] = decision.CdxJustification;
            }

            if (decision.CdxResponse.Count > 0)
            {
                analysis["response"] = new JsonArray([.. decision.CdxResponse.Select(r => (JsonNode)r)]);
            }

            analysis["detail"] = decision.Detail;
            analysis["firstIssued"] = Timestamp(finding.FirstSeen);
            analysis["lastUpdated"] = Timestamp(input.LastUpdated.TryGetValue(finding.Id, out var at) ? at : finding.LastSeen);

            var vulnerability = new JsonObject
            {
                ["bom-ref"] = $"finding-{finding.Id}",
                ["id"] = finding.RuleId,
                ["source"] = Source(finding.RuleId),
            };
            var references = new JsonArray();
            foreach (var alias in finding.Aliases.Where(a => a != finding.RuleId).Distinct(StringComparer.Ordinal))
            {
                references.Add(new JsonObject { ["id"] = alias, ["source"] = Source(alias) });
            }

            if (references.Count > 0)
            {
                vulnerability["references"] = references;
            }

            vulnerability["ratings"] = new JsonArray { new JsonObject { ["severity"] = finding.Severity, ["method"] = "other" } };
            var cwes = finding.Cwes.Select(CweNumber).OfType<int>().Distinct().ToList();
            if (cwes.Count > 0)
            {
                vulnerability["cwes"] = new JsonArray([.. cwes.Select(c => (JsonNode)c)]);
            }

            vulnerability["description"] = finding.Title;
            if (finding.FixedVersions.Count > 0)
            {
                vulnerability["recommendation"] = $"Upgrade to {string.Join(" or ", finding.FixedVersions)}.";
            }

            vulnerability["analysis"] = analysis;
            vulnerability["affects"] = new JsonArray { new JsonObject { ["ref"] = finding.Purl } };
            vulnerabilities.Add(vulnerability);
        }

        var bom = new JsonObject
        {
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = "1.6",
            ["serialNumber"] = $"urn:uuid:{Guid.NewGuid()}",
            ["version"] = 1,
            ["metadata"] = new JsonObject
            {
                ["timestamp"] = Timestamp(input.Generated),
                ["tools"] = new JsonObject
                {
                    ["components"] = new JsonArray
                    {
                        new JsonObject { ["type"] = "application", ["name"] = "mrSecScan", ["version"] = input.ToolVersion },
                    },
                },
                ["component"] = product,
            },
            ["components"] = components,
            ["vulnerabilities"] = vulnerabilities,
        };
        return bom.ToJsonString(Options);
    }

    /// <summary>Where a vulnerability id is described: OSV covers OSV, GHSA and CVE ids.</summary>
    internal static JsonObject Source(string id) => id.StartsWith("CVE-", StringComparison.Ordinal)
        ? new JsonObject { ["name"] = "NVD", ["url"] = $"https://nvd.nist.gov/vuln/detail/{id}" }
        : new JsonObject { ["name"] = "OSV", ["url"] = $"https://osv.dev/vulnerability/{id}" };

    internal static int? CweNumber(string cwe) =>
        cwe.StartsWith("CWE-", StringComparison.OrdinalIgnoreCase) && int.TryParse(cwe.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;

    internal static string Timestamp(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
