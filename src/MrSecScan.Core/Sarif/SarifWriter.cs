using System.Text.Json;
using System.Text.Json.Nodes;
using MrSecScan.Core.Model;

namespace MrSecScan.Core.Sarif;

/// <summary>Writes scan results as SARIF 2.1.0, one run per engine.</summary>
public static class SarifWriter
{
    public const string FingerprintKey = "mrSecScan/v1";
    private const string SchemaUri = "https://json.schemastore.org/sarif-2.1.0.json";

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static string Write(ScanResult result)
    {
        var runs = new JsonArray();
        foreach (var run in result.Runs)
        {
            var findings = result.Findings.Where(f => f.Raw.Engine == run.Engine).ToList();
            runs.Add(BuildRun(run, findings, result));
        }

        var log = new JsonObject
        {
            ["$schema"] = SchemaUri,
            ["version"] = "2.1.0",
            ["runs"] = runs,
        };
        return log.ToJsonString(Options);
    }

    private static JsonObject BuildRun(EngineRun run, IReadOnlyList<Finding> findings, ScanResult result)
    {
        var rules = new JsonArray();
        foreach (var group in findings.GroupBy(f => f.Raw.RuleId).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            var first = group.First().Raw;
            rules.Add(new JsonObject
            {
                ["id"] = group.Key,
                ["properties"] = new JsonObject { ["tags"] = ToArray(first.Cwes) },
            });
        }

        var results = new JsonArray();
        foreach (var finding in findings)
        {
            results.Add(BuildResult(finding));
        }

        var notifications = new JsonArray();
        foreach (var warning in run.Warnings)
        {
            notifications.Add(new JsonObject { ["level"] = "warning", ["message"] = new JsonObject { ["text"] = warning } });
        }

        var driver = new JsonObject
        {
            ["name"] = run.Engine,
            ["rules"] = rules,
        };
        if (run.EngineVersion is not null)
        {
            driver["version"] = run.EngineVersion;
        }

        return new JsonObject
        {
            ["tool"] = new JsonObject { ["driver"] = driver },
            ["originalUriBaseIds"] = new JsonObject
            {
                ["SRCROOT"] = new JsonObject { ["uri"] = new Uri(EnsureTrailingSeparator(result.Root)).AbsoluteUri },
            },
            ["invocations"] = new JsonArray
            {
                new JsonObject
                {
                    ["executionSuccessful"] = true,
                    ["startTimeUtc"] = result.StartedAt.UtcDateTime.ToString("O"),
                    ["endTimeUtc"] = result.FinishedAt.UtcDateTime.ToString("O"),
                    ["toolExecutionNotifications"] = notifications,
                },
            },
            ["results"] = results,
        };
    }

    private static JsonObject BuildResult(Finding finding)
    {
        var raw = finding.Raw;
        var region = new JsonObject { ["startLine"] = raw.Location.StartLine };
        if (raw.Location.StartColumn is { } column)
        {
            region["startColumn"] = column;
        }

        var location = new JsonObject
        {
            ["physicalLocation"] = new JsonObject
            {
                ["artifactLocation"] = new JsonObject { ["uri"] = raw.Location.Path, ["uriBaseId"] = "SRCROOT" },
                ["region"] = region,
            },
        };
        if (raw.Location.LogicalLocation is { } logical)
        {
            location["logicalLocations"] = new JsonArray { new JsonObject { ["fullyQualifiedName"] = logical } };
        }

        var properties = new JsonObject
        {
            ["severity"] = raw.Severity.ToWireName(),
            ["cwe"] = ToArray(raw.Cwes),
            ["engine"] = raw.Engine,
            ["kind"] = raw.Kind switch
            {
                FindingKind.DependencyVulnerability => "dependency_vuln",
                FindingKind.Licence => "licence",
                _ => "sast",
            },
        };
        if (raw.Dependency is { } dependency)
        {
            properties["purl"] = dependency.Purl;
            properties["aliases"] = ToArray(dependency.Aliases);
            properties["fixedVersions"] = ToArray(dependency.FixedVersions);
            properties["knownExploited"] = dependency.KnownExploited;
            if (dependency.CvssScore is { } score)
            {
                properties["cvssScore"] = score;
            }
        }

        if (raw.Licence is { } licenceDetails)
        {
            properties["purl"] = licenceDetails.Purl;
            properties["licence"] = licenceDetails.Expression;
            properties["policyResult"] = licenceDetails.Decision.ToString().ToLowerInvariant();
        }

        return new JsonObject
        {
            ["ruleId"] = raw.RuleId,
            ["level"] = raw.Severity.ToSarifLevel(),
            ["message"] = new JsonObject { ["text"] = raw.Message },
            ["locations"] = new JsonArray { location },
            ["partialFingerprints"] = new JsonObject
            {
                [FingerprintKey] = finding.Fingerprint,
                ["mrSecScan/snippetHash"] = finding.SnippetHash,
            },
            ["properties"] = properties,
        };
    }

    private static JsonArray ToArray(IEnumerable<string> values)
    {
        var array = new JsonArray();
        foreach (var value in values)
        {
            array.Add(value);
        }

        return array;
    }

    private static string EnsureTrailingSeparator(string path) =>
        path.EndsWith(Path.DirectorySeparatorChar) ? path : path + Path.DirectorySeparatorChar;
}
