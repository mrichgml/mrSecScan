using System.Text.Json;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Fingerprinting;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;
using MrSecScan.Core.Sbom;
using MrSecScan.Engines.Sca;

namespace MrSecScan.Tests;

public class ScaTests
{
    private static readonly string Root = OperatingSystem.IsWindows() ? @"C:\repo" : "/repo";
    private static readonly ScanContext Context = new(Root);
    private static readonly string PomPath = JsonEncodedText.Encode(Path.Combine(Root, "svc", "pom.xml")).ToString();

    private static string Output(string version = "2.14.1") => $$"""
        {
          "results": [{
            "source": { "path": "{{PomPath}}", "type": "lockfile" },
            "packages": [
              {
                "package": { "name": "org.apache.logging.log4j:log4j-core", "version": "{{version}}", "ecosystem": "Maven",
                             "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@{{version}}" },
                "licenses": ["Apache-2.0"],
                "vulnerabilities": [
                  { "id": "GHSA-jfh8-c2jp-5v3q", "aliases": ["CVE-2021-44228"], "summary": "Remote code injection in Log4j",
                    "affected": [{ "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "2.0" }, { "fixed": "2.15.0" }] }] }],
                    "database_specific": { "cwe_ids": ["CWE-502", "CWE-917"], "severity": "CRITICAL" } },
                  { "id": "GHSA-7rjr-3q55-vv33", "aliases": ["CVE-2021-45046"], "summary": "Incomplete fix",
                    "affected": [{ "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "2.0" }, { "fixed": "2.16.0" }] }] }],
                    "database_specific": { "cwe_ids": ["CWE-917"], "severity": "MODERATE" } }
                ],
                "groups": [
                  { "ids": ["GHSA-jfh8-c2jp-5v3q"], "aliases": ["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"], "max_severity": "10.0" },
                  { "ids": ["GHSA-7rjr-3q55-vv33"], "aliases": ["CVE-2021-45046", "GHSA-7rjr-3q55-vv33"], "max_severity": "" }
                ]
              },
              {
                "package": { "name": "xunit", "version": "2.9.3", "ecosystem": "NuGet", "purl": "pkg:nuget/xunit@2.9.3" },
                "dependency_groups": ["dev"]
              }
            ]
          }]
        }
        """;

    private static KevCatalog Kev() => KevCatalog.Parse("""{ "vulnerabilities": [ { "cveID": "CVE-2021-44228" } ] }""");

    [Fact]
    public void Parses_components()
    {
        var (components, _) = OsvScannerOutput.Parse(Output(), Context, KevCatalog.Empty);

        Assert.Equal(2, components.Count);
        var log4j = components[0];
        Assert.Equal("org.apache.logging.log4j", log4j.Group);
        Assert.Equal("log4j-core", log4j.Name);
        Assert.Equal("svc/pom.xml", log4j.SourcePath);
        Assert.Equal(["Apache-2.0"], log4j.Licences);
        Assert.Equal(["dev"], components[1].DependencyGroups);
    }

    [Fact]
    public void One_finding_per_advisory_group_with_aliases_fixes_and_cwes()
    {
        var (_, findings) = OsvScannerOutput.Parse(Output(), Context, KevCatalog.Empty);

        Assert.Equal(2, findings.Count);
        var log4shell = findings[0];
        Assert.Equal("GHSA-jfh8-c2jp-5v3q", log4shell.RuleId);
        Assert.Equal(FindingKind.DependencyVulnerability, log4shell.Kind);
        Assert.Equal(["CVE-2021-44228"], log4shell.Dependency!.Aliases);
        Assert.Equal(["2.15.0"], log4shell.Dependency.FixedVersions);
        Assert.Equal(10.0, log4shell.Dependency.CvssScore);
        Assert.Equal(Severity.Critical, log4shell.Severity);
        Assert.Equal(["CWE-502", "CWE-917"], log4shell.Cwes);
        Assert.Contains("Fixed in 2.15.0", log4shell.Message, StringComparison.Ordinal);
        Assert.Equal("svc/pom.xml", log4shell.Location.Path);
    }

    [Fact]
    public void Falls_back_to_advisory_label_without_cvss() =>
        Assert.Equal(Severity.Medium, OsvScannerOutput.Parse(Output(), Context, KevCatalog.Empty).Findings[1].Severity);

    [Fact]
    public void Kev_listed_cve_is_flagged_and_raised()
    {
        var findings = OsvScannerOutput.Parse(Output(), Context, Kev()).Findings;

        Assert.True(findings[0].Dependency!.KnownExploited);
        Assert.False(findings[1].Dependency!.KnownExploited);
        Assert.Equal(Severity.Critical, findings[0].Severity);
    }

    [Theory]
    [InlineData(9.8, Severity.Critical)]
    [InlineData(7.0, Severity.High)]
    [InlineData(4.0, Severity.Medium)]
    [InlineData(0.1, Severity.Low)]
    [InlineData(0, Severity.Info)]
    public void Cvss_bands(double score, Severity expected) => Assert.Equal(expected, OsvScannerOutput.FromCvss(score));

    [Fact]
    public void Upgrading_to_another_vulnerable_version_keeps_fingerprint()
    {
        using var dir = new TempDirectory();
        var a = OsvScannerOutput.Parse(Output("2.14.1"), Context, KevCatalog.Empty).Findings[0];
        var b = OsvScannerOutput.Parse(Output("2.14.0"), Context, KevCatalog.Empty).Findings[0];

        Assert.Equal(
            new Fingerprinter(dir.Path).Assign([a]).Single().Fingerprint,
            new Fingerprinter(dir.Path).Assign([b]).Single().Fingerprint);
    }

    [Fact]
    public void Empty_or_unexpected_output_is_safe()
    {
        var (components, findings) = OsvScannerOutput.Parse("{}", Context, KevCatalog.Empty);
        Assert.Empty(components);
        Assert.Empty(findings);
    }

    [Fact]
    public void Offline_mode_arguments()
    {
        Assert.Contains("--offline-vulnerabilities", OsvScannerAdapter.BuildArguments("/r", offline: true));
        Assert.DoesNotContain("--offline-vulnerabilities", OsvScannerAdapter.BuildArguments("/r", offline: false));
        Assert.Contains("--offline", OsvScannerAdapter.BuildArguments("/r", offline: true, strictOffline: true));
        Assert.DoesNotContain("--offline-vulnerabilities", OsvScannerAdapter.BuildArguments("/r", offline: true, strictOffline: true));
        Assert.Contains("--licenses", OsvScannerAdapter.BuildArguments("/r", offline: false));
        Assert.Equal("2.8.0", OsvScannerAdapter.ParseVersion("osv-scanner version: 2.8.0\nosv-scalibr version: 0.5.4"));
    }

    [Fact]
    public void CycloneDx_contains_components_and_vulnerabilities()
    {
        var (components, raws) = OsvScannerOutput.Parse(Output(), Context, Kev());
        var now = DateTimeOffset.UtcNow;
        var findings = new Fingerprinter(Root).Assign(raws);
        var result = new ScanResult(Root, now, now, [new EngineRun("osv-scanner", "2.8.0", raws, [], TimeSpan.Zero, components)], findings);

        using var bom = JsonDocument.Parse(CycloneDxWriter.Write(result, "0.1.0", "svc", Guid.Empty));
        var root = bom.RootElement;

        Assert.Equal("CycloneDX", root.GetProperty("bomFormat").GetString());
        Assert.Equal("1.6", root.GetProperty("specVersion").GetString());
        Assert.Equal("urn:uuid:00000000-0000-0000-0000-000000000000", root.GetProperty("serialNumber").GetString());
        Assert.Equal("svc", root.GetProperty("metadata").GetProperty("component").GetProperty("name").GetString());

        var log4j = root.GetProperty("components").EnumerateArray().Single(c => c.GetProperty("name").GetString() == "log4j-core");
        Assert.Equal("org.apache.logging.log4j", log4j.GetProperty("group").GetString());
        Assert.Equal("Apache-2.0", log4j.GetProperty("licenses")[0].GetProperty("license").GetProperty("id").GetString());
        var xunit = root.GetProperty("components").EnumerateArray().Single(c => c.GetProperty("name").GetString() == "xunit");
        Assert.Equal("excluded", xunit.GetProperty("scope").GetString());

        var vulnerability = root.GetProperty("vulnerabilities").EnumerateArray().Single(v => v.GetProperty("id").GetString() == "GHSA-jfh8-c2jp-5v3q");
        Assert.Equal("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", vulnerability.GetProperty("affects")[0].GetProperty("ref").GetString());
        Assert.Equal(10.0, vulnerability.GetProperty("ratings")[0].GetProperty("score").GetDouble());
        Assert.Equal(502, vulnerability.GetProperty("cwes")[0].GetInt32());
        Assert.Equal("CVE-2021-44228", vulnerability.GetProperty("references")[0].GetProperty("id").GetString());
        Assert.Equal("true", vulnerability.GetProperty("properties")[0].GetProperty("value").GetString());
    }

    [Fact]
    public void Minimum_elements_report_gaps_honestly()
    {
        var checks = SbomMinimumElements.Check(
        [
            new Component("pkg:nuget/a@1.0", "NuGet", null, "a", "1.0", "x", [], []),
            new Component("pkg:generic/b@", "", null, "b", "", "x", [], []),
        ]);

        Assert.False(checks.Single(c => c.Element == "Version").Passed);
        Assert.False(checks.Single(c => c.Element == "Unique identifier").Passed);
        Assert.False(checks.Single(c => c.Element == "Supplier").Passed);
        Assert.False(checks.Single(c => c.Element == "Dependency relationship").Passed);
        Assert.True(checks.Single(c => c.Element == "Timestamp").Passed);
    }

    [RequiresOnlineFact("osv-scanner")]
    public async Task Finds_known_vulnerabilities_in_dependency_fixtures()
    {
        var root = Path.Combine(Repo.Root, "fixtures", "deps");
        var kev = KevCatalog.Parse("""{ "vulnerabilities": [ { "cveID": "CVE-2021-44228" } ] }""");
        var run = await new OsvScannerAdapter(new ProcessRunner(), kev).RunAsync(new ScanContext(root), TestContext.Current.CancellationToken);

        Assert.True(run.Warnings.Count == 0, string.Join('\n', run.Warnings));
        Assert.Contains(run.Components!, c => c.Purl == "pkg:nuget/newtonsoft.json@12.0.1" || c.Purl == "pkg:nuget/Newtonsoft.Json@12.0.1");
        Assert.Contains(run.Components!, c => c.Name == "log4j-core" && c.Version == "2.14.1" && c.Licences.Contains("Apache-2.0"));

        bool Has(string id) => run.Findings.Any(f => f.RuleId == id || f.Dependency!.Aliases.Contains(id));
        Assert.True(Has("CVE-2021-44228"), "Log4Shell not found");
        Assert.True(Has("GHSA-5crp-9r3c-p9vr"), "Newtonsoft.Json advisory not found");
        Assert.Contains(run.Findings, f => f.Dependency!.KnownExploited && f.Severity == Severity.Critical);
    }

    [RequiresOnlineFact("osv-scanner")]
    public async Task Finds_packages_and_advisories_in_cargo_lock()
    {
        var root = Path.Combine(Repo.Root, "fixtures", "rust");
        var run = await new OsvScannerAdapter(new ProcessRunner()).RunAsync(new ScanContext(root), TestContext.Current.CancellationToken);

        Assert.True(run.Warnings.Count == 0, string.Join('\n', run.Warnings));
        Assert.Contains(run.Components!, c => c.Name == "time" && c.Version == "0.1.44" && c.SourcePath.Replace('\\', '/') == "Cargo.lock");
        Assert.Contains(run.Components!, c => c.Purl.StartsWith("pkg:cargo/time@0.1.44", StringComparison.Ordinal));
        bool Has(string id) => run.Findings.Any(f => f.RuleId == id || (f.Dependency?.Aliases.Contains(id) ?? false));
        Assert.True(Has("RUSTSEC-2020-0071") || Has("GHSA-wcg3-cvx6-7396"), "time 0.1.44 advisory not found from Cargo.lock");
    }
}
