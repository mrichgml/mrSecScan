using MrSecScan.Cli;
using MrSecScan.Core.Model;
using MrSecScan.Core.Sarif;
using MrSecScan.Core.Sbom;
using MrSecScan.Server.Data;
using MrSecScan.Server.Vex;
using CoreFinding = MrSecScan.Core.Model.Finding;
using ServerFinding = MrSecScan.Server.Data.Finding;

namespace MrSecScan.Tests;

public class SchemaValidationTests
{
    [Fact]
    public void Sarif_output_matches_the_official_schema()
    {
        var raw = new RawFinding("cppcheck", "nullPointer", "Null pointer", Severity.High,
            new SourceLocation("src/a.cpp", 20, 17, "ns::f"), ["CWE-476"]);
        var licence = new RawFinding("licence", "licence-review", "Licence needs review", Severity.Medium,
            new SourceLocation("package-lock.json", 1), [], FindingKind.Licence,
            Licence: new LicenceDetails("pkg:npm/example@1.0.0", "MIT", MrSecScan.Core.Licensing.LicenceDecision.Review));
        var now = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var result = new ScanResult(
            "/repo",
            now,
            now,
            [
                new EngineRun("cppcheck", "2.13.0", [raw], ["something odd"], TimeSpan.Zero),
                new EngineRun("licence", null, [licence], [], TimeSpan.Zero),
            ],
            [
                new CoreFinding(raw, new string('a', 64), new string('b', 64)),
                new CoreFinding(licence, new string('c', 64), new string('d', 64)),
            ]);

        OfficialSchemas.AssertValid(OfficialSchemas.Sarif, SarifWriter.Write(result));
        OfficialSchemas.AssertInvalid(OfficialSchemas.Sarif, """{"version":"2.1.0"}""");
    }

    [Fact]
    public void CycloneDx_sbom_matches_the_official_schema()
    {
        var component = new Component(
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "Maven",
            "org.apache.logging.log4j",
            "log4j-core",
            "2.14.1",
            "pom.xml",
            [],
            ["Apache-2.0"]);
        var dual = new Component(
            "pkg:npm/dual@1.0.0",
            "npm",
            null,
            "dual",
            "1.0.0",
            "package-lock.json",
            ["dev"],
            ["Apache-2.0 OR MIT"]);
        var raw = new RawFinding(
            "osv-scanner",
            "GHSA-jfh8-c2jp-5v3q",
            "Remote code injection in Log4j",
            Severity.Critical,
            new SourceLocation("pom.xml", 1),
            ["CWE-502"],
            FindingKind.DependencyVulnerability,
            new DependencyDetails(component.Purl, ["CVE-2021-44228"], 10.0, ["2.15.0"], true));
        var info = new RawFinding(
            "osv-scanner",
            "GHSA-info",
            "Informational advisory",
            Severity.Info,
            new SourceLocation("pom.xml", 1),
            [],
            FindingKind.DependencyVulnerability,
            new DependencyDetails(component.Purl, [], null, [], false));
        var now = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var result = new ScanResult(
            "/repo",
            now,
            now,
            [new EngineRun("osv-scanner", "2.8.0", [raw, info], [], TimeSpan.Zero, [component, dual])],
            [
                new CoreFinding(raw, new string('a', 64), new string('b', 64)),
                new CoreFinding(info, new string('c', 64), new string('d', 64)),
            ]);

        OfficialSchemas.AssertValid(OfficialSchemas.CycloneDx, CycloneDxWriter.Write(result, "0.1.0", "svc", Guid.Empty));
        OfficialSchemas.AssertInvalid(OfficialSchemas.CycloneDx, """{"bomFormat":"CycloneDX"}""");
    }

    [Fact]
    public void Spdx_sbom_matches_the_official_schema()
    {
        var component = new Component(
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "Maven",
            "org.apache.logging.log4j",
            "log4j-core",
            "2.14.1",
            "pom.xml",
            [],
            ["Apache-2.0"]);
        var dual = new Component(
            "pkg:npm/dual@1.0.0",
            "npm",
            null,
            "dual",
            "1.0.0",
            "package-lock.json",
            ["dev"],
            ["Apache-2.0 OR MIT"]);
        var raw = new RawFinding(
            "osv-scanner",
            "GHSA-jfh8-c2jp-5v3q",
            "Remote code injection in Log4j",
            Severity.Critical,
            new SourceLocation("pom.xml", 1),
            ["CWE-502"],
            FindingKind.DependencyVulnerability,
            new DependencyDetails(component.Purl, ["CVE-2021-44228"], 10.0, ["2.15.0"], true));
        var now = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var result = new ScanResult(
            "/repo",
            now,
            now,
            [new EngineRun("osv-scanner", "2.8.0", [raw], [], TimeSpan.Zero, [component, dual])],
            [new CoreFinding(raw, new string('a', 64), new string('b', 64))]);

        var spdx = SpdxWriter.Write(result, "0.1.0", "svc", Guid.Empty);
        OfficialSchemas.AssertValid(OfficialSchemas.Spdx, spdx);
        OfficialSchemas.AssertValid(OfficialSchemas.Spdx, SpdxWriter.FromCycloneDx(CycloneDxWriter.Write(result, "0.1.0", "svc", Guid.Empty)));
        OfficialSchemas.AssertInvalid(OfficialSchemas.Spdx, """{"spdxVersion":"SPDX-2.3"}""");

        var stored = SbomFormats.ForStorage(spdx);
        OfficialSchemas.AssertValid(OfficialSchemas.CycloneDx, stored);
        OfficialSchemas.AssertValid(OfficialSchemas.Spdx, SbomFormats.ToSpdx(stored));
    }

    [Fact]
    public void CycloneDx_and_csaf_vex_match_the_official_schemas()
    {
        var input = SampleVex();
        OfficialSchemas.AssertValid(OfficialSchemas.CycloneDx, CycloneDxVexWriter.Write(input));
        OfficialSchemas.AssertValid(OfficialSchemas.Csaf, CsafVexWriter.Write(input, Publisher()));
        var published = new CsafTracking(
            CsafVexWriter.PublishedTrackingId(Guid.Parse("00112233-4455-6677-8899-aabbccddeeff")),
            "2",
            new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero),
            new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero),
            [
                ("1", "2026-12-01T00:00:00Z", "Initial release."),
                ("2", "2026-12-20T12:00:00Z", "Updated from the current scan and triage state."),
            ]);
        OfficialSchemas.AssertValid(OfficialSchemas.Csaf, CsafVexWriter.Write(input, Publisher(), published));
        OfficialSchemas.AssertInvalid(OfficialSchemas.Csaf, """{"document":{}}""");
    }

    [Fact]
    public void Empty_vex_matches_the_official_schemas()
    {
        var input = new VexInput(
            new Project { Name = "empty", RepositoryUrl = "https://example.com/empty" },
            null,
            [],
            new Dictionary<Guid, DateTimeOffset>(),
            new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero),
            "0.1.0");

        OfficialSchemas.AssertValid(OfficialSchemas.CycloneDx, CycloneDxVexWriter.Write(input));
        OfficialSchemas.AssertValid(OfficialSchemas.Csaf, CsafVexWriter.Write(input, Publisher()));
    }

    [Theory]
    [InlineData("cpp")]
    [InlineData("csharp")]
    [InlineData("java")]
    [InlineData("rust")]
    [InlineData("fsharp")]
    public async Task Fixture_sarif_matches_the_official_schema(string fixture)
    {
        using var dir = new TempDirectory();
        var sarif = Path.Combine(dir.Path, fixture + ".sarif");
        using var output = new StringWriter();
        using var error = new StringWriter();
        var code = await CliApp.RunAsync(
            ["scan", Path.Combine(Repo.Root, "fixtures", fixture), "-o", sarif, "--no-licence-check"],
            output,
            error,
            TestContext.Current.CancellationToken);
        Assert.True(code is CliApp.ExitOk or CliApp.ExitPolicyFailed, error.ToString());
        OfficialSchemas.AssertValid(OfficialSchemas.Sarif, await File.ReadAllTextAsync(sarif, TestContext.Current.CancellationToken));
    }

    [RequiresToolFact(["osv-scanner"])]
    public async Task Fixture_sbom_matches_the_official_schema()
    {
        using var dir = new TempDirectory();
        var sarif = Path.Combine(dir.Path, "deps.sarif");
        var sbom = Path.Combine(dir.Path, "deps.cdx.json");
        using var output = new StringWriter();
        using var error = new StringWriter();
        var code = await CliApp.RunAsync(
            ["scan", Path.Combine(Repo.Root, "fixtures", "deps"), "-e", "osv-scanner", "-o", sarif, "--sbom", sbom, "--strict"],
            output,
            error,
            TestContext.Current.CancellationToken);
        Assert.True(code is CliApp.ExitOk or CliApp.ExitPolicyFailed, error.ToString());
        OfficialSchemas.AssertValid(OfficialSchemas.Sarif, await File.ReadAllTextAsync(sarif, TestContext.Current.CancellationToken));
        OfficialSchemas.AssertValid(OfficialSchemas.CycloneDx, await File.ReadAllTextAsync(sbom, TestContext.Current.CancellationToken));

        var spdx = Path.Combine(dir.Path, "deps.spdx.json");
        code = await CliApp.RunAsync(
            ["scan", Path.Combine(Repo.Root, "fixtures", "deps"), "-e", "osv-scanner", "-o", sarif, "--sbom", spdx, "--sbom-format", "spdx", "--strict"],
            output,
            error,
            TestContext.Current.CancellationToken);
        Assert.True(code is CliApp.ExitOk or CliApp.ExitPolicyFailed, error.ToString());
        OfficialSchemas.AssertValid(OfficialSchemas.Spdx, await File.ReadAllTextAsync(spdx, TestContext.Current.CancellationToken));
    }

    private static VexOptions Publisher() => new()
    {
        PublisherName = "Example Ltd",
        PublisherNamespace = "https://example.com",
    };

    private static VexInput SampleVex()
    {
        var now = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        ServerFinding Dep(string id, string purl, string state, string? reason, string? justification, params string[] aliases) => new()
        {
            Fingerprint = new string('a', 64),
            Kind = "dependency_vuln",
            Engine = "osv-scanner",
            RuleId = id,
            Title = id + " in " + purl,
            Severity = "high",
            Path = "package-lock.json",
            Purl = purl,
            Aliases = [.. aliases],
            FixedVersions = ["4.17.21"],
            Cwes = ["CWE-1321"],
            State = state,
            StateReason = reason,
            VexJustification = justification,
            AcceptedRiskExpires = state == FindingStates.AcceptedRisk ? new DateOnly(2027, 6, 30) : null,
            FirstSeen = now,
            LastSeen = now,
        };

        var findings = new[]
        {
            Dep("GHSA-p6mc-m468-83gw", "pkg:npm/lodash@4.17.15", FindingStates.New, null, null, "CVE-2020-8203"),
            Dep("GHSA-jf85-cpcp-j695", "pkg:npm/lodash@4.17.15", FindingStates.FalsePositive, "zipObjectDeep is never called", "code_not_reachable", "CVE-2019-10744"),
            Dep("GHSA-35jh-r3h4-6jhm", "pkg:npm/minimist@1.2.0", FindingStates.Confirmed, null, null, "CVE-2021-44906"),
            Dep("GHSA-29mw-wpgm-hmr9", "pkg:npm/lodash@4.17.15", FindingStates.WontFix, "Internal tool only", null),
            Dep("CVE-2021-23337", "pkg:npm/lodash@4.17.15", FindingStates.Fixed, null, null),
            Dep("GHSA-accepted", "pkg:npm/minimist@1.2.0", FindingStates.AcceptedRisk, "Low exposure", null),
        };

        return new VexInput(
            new Project { Name = "shop", RepositoryUrl = "https://example.com/shop.git" },
            "abc123",
            findings.ToList(),
            findings.ToDictionary(f => f.Id, _ => now),
            now,
            "0.1.0");
    }
}
