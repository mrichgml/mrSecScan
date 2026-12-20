using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Sarif;

namespace MrSecScan.Tests;

public class SarifImporterTests
{
    private static readonly string Root = OperatingSystem.IsWindows() ? @"C:\repo" : "/repo";
    private static readonly ScanContext Context = new(Root);
    private static readonly string BaseUri = "file:" + new Uri(Path.Combine(Root, "src", "main", "java") + Path.DirectorySeparatorChar).AbsolutePath;

    private static string Log(string results) => $$"""
        {
          "version": "2.1.0",
          "runs": [{
            "tool": { "driver": { "name": "SpotBugs", "version": "4.10.5", "rules": [
              { "id": "SQL_INJECTION_JDBC", "properties": { "tags": ["SECURITY"] },
                "relationships": [{ "target": { "id": "89", "toolComponent": { "name": "CWE" } } }] },
              { "id": "XSS_TO_WRITER", "properties": { "tags": ["SECURITY"] } },
              { "id": "SE_NO_SERIALVERSIONID", "properties": { "tags": ["BAD_PRACTICE"] } }
            ] } },
            "originalUriBaseIds": { "B1": { "uri": "{{BaseUri}}" } },
            "results": [{{results}}]
          }]
        }
        """;

    private static string Result(int ruleIndex, string level = "warning", string extra = "") => $$"""
        { "ruleIndex": {{ruleIndex}}, "level": "{{level}}", "message": { "text": " msg " },
          "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "fixture/Web.java", "uriBaseId": "B1" },
            "region": { "startLine": 22 } },
            "logicalLocations": [{ "fullyQualifiedName": "fixture.Web.doGet()" }] }] {{extra}} }
        """;

    private static SarifImportOptions SecurityOnly(IReadOnlyDictionary<string, string>? fallback = null) =>
        new("spotbugs", r => r.HasTag("SECURITY"), fallback);

    [Fact]
    public void Resolves_uri_base_and_reads_cwe_relationship()
    {
        var result = SarifImporter.Import(Log(Result(0)), Context, SecurityOnly());

        Assert.Equal("4.10.5", result.ToolVersion);
        var finding = Assert.Single(result.Findings);
        Assert.Equal("SQL_INJECTION_JDBC", finding.RuleId);
        Assert.Equal("src/main/java/fixture/Web.java", finding.Location.Path);
        Assert.Equal(22, finding.Location.StartLine);
        Assert.Equal("fixture.Web.doGet()", finding.Location.LogicalLocation);
        Assert.Equal(["CWE-89"], finding.Cwes);
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Equal("msg", finding.Message);
    }

    [Fact]
    public void Filters_by_rule_and_uses_fallback_cwe()
    {
        var findings = SarifImporter.Import(Log(Result(1) + "," + Result(2)), Context,
            SecurityOnly(new Dictionary<string, string> { ["XSS_TO_WRITER"] = "CWE-79" })).Findings;

        var finding = Assert.Single(findings);
        Assert.Equal(["CWE-79"], finding.Cwes);
        Assert.Equal(Severity.High, finding.Severity);
    }

    [Fact]
    public void Drops_suppressed_results() =>
        Assert.Empty(SarifImporter.Import(Log(Result(0, extra: ", \"suppressions\": [{}]")), Context, SecurityOnly()).Findings);

    [Fact]
    public void Plain_relative_uri_is_relative_to_root()
    {
        const string log = """
            { "runs": [{ "tool": { "driver": { "name": "pmd", "rules": [{ "id": "R", "properties": { "tags": ["Security"] } }] } },
              "results": [{ "ruleId": "R", "level": "note", "message": { "text": "m" },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/A.java" }, "region": { "startLine": 3, "startColumn": 7 } } }] }] }] }
            """;

        var finding = Assert.Single(SarifImporter.Import(log, Context, new SarifImportOptions("pmd", r => r.HasTag("security"))).Findings);
        Assert.Equal("src/A.java", finding.Location.Path);
        Assert.Equal(7, finding.Location.StartColumn);
        Assert.Equal(Severity.Low, finding.Severity);
    }

    [Fact]
    public void Fallback_cwe_applies_when_the_rule_table_omits_the_rule()
    {
        const string log = """
            { "runs": [{ "tool": { "driver": { "name": "roslyn", "rules": [] } },
              "results": [{ "ruleId": "CA5351", "level": "warning", "message": { "text": "m" },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "Crypto.cs" }, "region": { "startLine": 11 } } }] }] }] }
            """;

        var finding = Assert.Single(SarifImporter.Import(log, Context, new SarifImportOptions(
            "roslyn",
            rule => rule.Id == "CA5351",
            FallbackCweList: id => id == "CA5351" ? ["CWE-327"] : [])).Findings);
        Assert.Equal(["CWE-327"], finding.Cwes);
        Assert.Equal(Severity.Medium, finding.Severity);
    }

    [Theory]
    [InlineData("error", Severity.High)]
    [InlineData("warning", Severity.Medium)]
    [InlineData("note", Severity.Low)]
    [InlineData(null, Severity.Low)]
    public void Maps_levels(string? level, Severity expected) => Assert.Equal(expected, SarifImporter.MapLevel(level));
}
