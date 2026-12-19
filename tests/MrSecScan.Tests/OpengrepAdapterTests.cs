using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Engines.Opengrep;

namespace MrSecScan.Tests;

public class OpengrepAdapterTests
{
    private const string Output = """
        {
          "results": [
            {
              "check_id": "rules.opengrep.csharp.mrsecscan.csharp.xxe-xml-resolver",
              "path": "src/App/Data.cs",
              "start": { "line": 13, "col": 23 },
              "extra": {
                "message": "XML external entities can be resolved.\n",
                "severity": "ERROR",
                "metadata": { "cwe": "CWE-611", "mrsecscan-severity": "high" }
              }
            },
            {
              "check_id": "third.party.rule",
              "path": "./src/a.cpp",
              "start": { "line": 3 },
              "extra": {
                "message": "m",
                "severity": "WARNING",
                "metadata": { "cwe": ["CWE-79: Improper Neutralization of Input", "CWE-80"] }
              }
            }
          ],
          "errors": [ { "message": "Syntax error at line src/bad.cs:1\nmore" } ]
        }
        """;

    [Fact]
    public void Parses_results_cwes_severity_and_errors()
    {
        var (findings, warnings) = OpengrepAdapter.Parse(Output, new ScanContext("/repo"));

        Assert.Equal(2, findings.Count);
        var xxe = findings[0];
        Assert.Equal("opengrep", xxe.Engine);
        Assert.Equal("mrsecscan.csharp.xxe-xml-resolver", xxe.RuleId);
        Assert.Equal("XML external entities can be resolved.", xxe.Message);
        Assert.Equal(Severity.High, xxe.Severity);
        Assert.Equal(new SourceLocation("src/App/Data.cs", 13, 23), xxe.Location);
        Assert.Equal(["CWE-611"], xxe.Cwes);

        var other = findings[1];
        Assert.Equal("third.party.rule", other.RuleId);
        Assert.Equal(Severity.Medium, other.Severity);
        Assert.Equal("src/a.cpp", other.Location.Path);
        Assert.Equal(["CWE-79", "CWE-80"], other.Cwes);

        Assert.Single(warnings);
        Assert.Contains("1 error(s)", warnings[0], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("critical", "ERROR", Severity.Critical)]
    [InlineData(null, "ERROR", Severity.High)]
    [InlineData(null, "WARNING", Severity.Medium)]
    [InlineData(null, "INFO", Severity.Low)]
    [InlineData("bogus", null, Severity.Medium)]
    public void Maps_severity(string? declared, string? level, Severity expected) =>
        Assert.Equal(expected, OpengrepAdapter.MapSeverity(declared, level));

    [Fact]
    public void Runs_the_rule_pack_against_the_current_directory_without_build_output()
    {
        var args = OpengrepAdapter.BuildArguments("/rules", "/tmp/out.json");
        Assert.Equal(["scan", "--config", "/rules", "--json", "--output", "/tmp/out.json", "--quiet"], args.Take(7));
        Assert.Equal(".", args[^1]);
        Assert.Contains("obj", args);
    }

    [Fact]
    public void Rule_pack_ships_with_the_cli()
    {
        var shipped = Path.Combine(AppContext.BaseDirectory, "rules", "opengrep");
        Assert.True(Directory.Exists(shipped), shipped);
        Assert.NotEmpty(Directory.GetFiles(shipped, "*.yaml", SearchOption.AllDirectories));
        Assert.Empty(Directory.GetFiles(shipped, "*.cs", SearchOption.AllDirectories));
    }

    [Fact]
    public void Every_rule_declares_a_cwe_and_an_mrsecscan_severity()
    {
        foreach (var file in Directory.GetFiles(Path.Combine(Repo.Root, "rules", "opengrep"), "*.yaml", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(file);
            var rules = text.Split("- id: ", StringSplitOptions.None).Length - 1;
            Assert.True(rules > 0, file);
            Assert.Equal(rules, CountOf(text, "cwe: CWE-"));
            Assert.Equal(rules, CountOf(text, "mrsecscan-severity: "));
            Assert.Equal(rules, CountOf(text, "- id: mrsecscan."));
        }
    }

    private static int CountOf(string text, string value) => text.Split(value).Length - 1;
}
