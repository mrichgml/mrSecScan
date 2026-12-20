using MrSecScan.VisualStudio.Core;

namespace MrSecScan.VisualStudio.Core.Tests;

public class SarifReaderTests
{
    private const string MrSecScanSarif = """
        {
          "version": "2.1.0",
          "runs": [{
            "tool": { "driver": { "name": "mrSecScan" } },
            "originalUriBaseIds": { "SRCROOT": { "uri": "file:///repo/" } },
            "results": [
              {
                "ruleId": "cppcheck.bufferAccessOutOfBounds",
                "level": "error",
                "message": { "text": "Buffer overrun" },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/a.cpp", "uriBaseId": "SRCROOT" }, "region": { "startLine": 12, "startColumn": 3 } } }],
                "partialFingerprints": { "mrSecScan/v1": "fp-1" },
                "properties": { "severity": "critical", "engine": "cppcheck", "cwe": ["CWE-787"], "kind": "sast" }
              },
              {
                "ruleId": "GHSA-xxxx",
                "level": "warning",
                "message": { "text": "Vulnerable package" },
                "properties": { "severity": "medium", "kind": "dependency_vuln", "purl": "pkg:nuget/Foo@1.0.0", "fixedVersions": ["1.0.1"] }
              }
            ]
          }]
        }
        """;

    [Fact]
    public void ReadsMrSecScanProperties()
    {
        var findings = SarifReader.Read(MrSecScanSarif);

        Assert.Equal(2, findings.Count);
        var first = findings[0];
        Assert.Equal("fp-1", first.Fingerprint);
        Assert.Equal(Severity.Critical, first.Severity);
        Assert.Equal("cppcheck", first.Engine);
        Assert.Equal("src/a.cpp", first.Path);
        Assert.Equal(12, first.Line);
        Assert.Equal(3, first.Column);
        Assert.Equal(["CWE-787"], first.Cwes);
        Assert.Null(first.Id);
        Assert.Equal(TriageStates.New, first.State);

        var dependency = findings[1];
        Assert.Equal("dependency_vuln", dependency.Kind);
        Assert.Equal("pkg:nuget/Foo@1.0.0", dependency.Purl);
        Assert.Equal(["1.0.1"], dependency.FixedVersions);
    }

    [Fact]
    public void FallsBackForOtherTools()
    {
        const string sarif = """
            { "version": "2.1.0", "runs": [{ "tool": { "driver": { "name": "OtherTool" } }, "results": [
              { "ruleId": "R1", "level": "note", "message": { "text": "m" },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": ".\\dir\\b.cs" }, "region": { "startLine": 4 } } }] }
            ] }] }
            """;

        var finding = Assert.Single(SarifReader.Read(sarif));

        Assert.Equal(Severity.Low, finding.Severity);
        Assert.Equal("dir/b.cs", finding.Path);
        Assert.Equal("OtherTool:R1:dir/b.cs:4", finding.Fingerprint);
    }

    [Fact]
    public void MakesAbsolutePathsRelativeToTheRepository()
    {
        var root = Path.Combine(Path.GetTempPath(), "mrsecscan-vs-root");
        var file = new Uri(Path.Combine(root, "src", "c.cs")).AbsoluteUri;
        var sarif = $$"""
            { "version": "2.1.0", "runs": [{ "tool": { "driver": { "name": "t" } }, "results": [
              { "ruleId": "R", "message": { "text": "m" },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "{{file}}" } } }] }
            ] }] }
            """;

        var finding = Assert.Single(SarifReader.Read(sarif, root));

        Assert.Equal("src/c.cs", finding.Path);
        Assert.Equal(1, finding.Line);
    }

    [Fact]
    public void SortsMostSevereFirst()
    {
        const string sarif = """
            { "version": "2.1.0", "runs": [{ "tool": { "driver": { "name": "t" } }, "results": [
              { "ruleId": "low", "level": "note", "message": { "text": "m" } },
              { "ruleId": "high", "level": "error", "message": { "text": "m" } }
            ] }] }
            """;

        Assert.Equal(["high", "low"], SarifReader.Read(sarif).Select(f => f.RuleId));
    }
}
