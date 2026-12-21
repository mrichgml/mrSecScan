using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Engines.DotNet;

namespace MrSecScan.Tests;

public class RoslynAnalyzersAdapterTests
{
    private static readonly string Root = OperatingSystem.IsWindows() ? @"C:\repo" : "/repo";
    private static readonly ScanContext Context = new(Root);
    private static readonly string FileUri = new Uri(Path.Combine(Root, "src", "App", "Web.cs")).AbsoluteUri;

    private static string Log(string results) => $$"""
        {
          "version": "2.1.0",
          "runs": [{
            "tool": { "driver": { "name": "Microsoft (R) Visual C# Compiler", "rules": [
              { "id": "CA3001", "properties": { "category": "Security" } },
              { "id": "CA9999", "properties": { "category": "Security" } },
              { "id": "CA1822", "properties": { "category": "Performance" } }
            ] } },
            "results": [{{results}}]
          }]
        }
        """;

    private static string Result(string rule, string level = "warning", int line = 35, string extra = "") => $$"""
        { "ruleId": "{{rule}}", "level": "{{level}}", "message": { "text": "msg {{rule}}" },
          "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "{{FileUri}}" },
            "region": { "startLine": {{line}}, "startColumn": 13 } } }] {{extra}} }
        """;

    [Fact]
    public void Keeps_security_rules_and_drops_others()
    {
        var findings = RoslynAnalyzersAdapter.Parse(Log(string.Join(",", Result("CA3001"), Result("CA1822"), Result("SYSLIB0014"))), Context);

        var finding = Assert.Single(findings);
        Assert.Equal("CA3001", finding.RuleId);
        Assert.Equal("src/App/Web.cs", finding.Location.Path);
        Assert.Equal(35, finding.Location.StartLine);
        Assert.Equal(13, finding.Location.StartColumn);
        Assert.Equal(["CWE-89"], finding.Cwes);
        Assert.Equal(Severity.High, finding.Severity);
    }

    [Fact]
    public void Security_category_rule_without_cwe_is_medium()
    {
        var finding = Assert.Single(RoslynAnalyzersAdapter.Parse(Log(Result("CA9999")), Context));
        Assert.Empty(finding.Cwes);
        Assert.Equal(Severity.Medium, finding.Severity);
    }

    [Fact]
    public void Known_cwe_rule_kept_even_without_rule_metadata() =>
        Assert.Single(RoslynAnalyzersAdapter.Parse(Log(Result("CA5351")), Context));

    [Fact]
    public void Error_level_is_high() =>
        Assert.Equal(Severity.High, Assert.Single(RoslynAnalyzersAdapter.Parse(Log(Result("CA9999", "error")), Context)).Severity);

    [Fact]
    public void Suppressed_results_are_dropped() =>
        Assert.Empty(RoslynAnalyzersAdapter.Parse(Log(Result("CA3001", extra: ", \"suppressions\": [{ \"kind\": \"inSource\" }]")), Context));

    [Fact]
    public void Deduplicates_multi_target_results()
    {
        var a = new RawFinding("roslyn", "CA3001", "m", Severity.High, new SourceLocation("a.cs", 1, 2), []);
        Assert.Single(RoslynAnalyzersAdapter.Deduplicate([a, a with { Message = "other tfm" }]));
    }

    [Theory]
    [InlineData("CA2300", "CWE-502")]
    [InlineData("CA3006", "CWE-78")]
    [InlineData("CA5359", "CWE-295")]
    public void Maps_cwes(string rule, string cwe) => Assert.Equal([cwe], RoslynCwes.For(rule));

    [Fact]
    public void Prefers_solution_over_projects()
    {
        using var dir = new TempDirectory();
        dir.Write("a/A.csproj", "<Project />");
        var solution = dir.Write("All.slnx", "<Solution />");

        Assert.Equal([solution], RoslynAnalyzersAdapter.FindBuildTargets(dir.Path));
    }

    [Fact]
    public void Finds_projects_when_no_solution()
    {
        using var dir = new TempDirectory();
        var project = dir.Write("a/A.csproj", "<Project />");
        dir.Write("a/obj/Ignored.csproj", "<Project />");

        Assert.Equal([Path.GetFullPath(project)], RoslynAnalyzersAdapter.FindBuildTargets(dir.Path).Select(Path.GetFullPath));
    }

    [Fact]
    public void Build_injects_error_log_targets()
    {
        var args = RoslynAnalyzersAdapter.BuildArguments("x.slnx", "/t/m.targets", "/t/logs");
        Assert.Contains("-p:AnalysisModeSecurity=All", args);
        Assert.Contains("-p:CustomAfterMicrosoftCommonTargets=/t/m.targets", args);
        Assert.Contains("-p:MrSecScanErrorLogDir=/t/logs", args);
    }

    [Fact]
    public void Runtime_only_dotnet_host_is_not_an_sdk()
    {
        var previous = Environment.GetEnvironmentVariable("DOTNET_ROOT");
        Environment.SetEnvironmentVariable("DOTNET_ROOT", null);
        try
        {
            using var dir = new TempDirectory();
            var host = Path.Combine(dir.Path, "dotnet");
            File.WriteAllText(host, "");
            Assert.False(RoslynAnalyzersAdapter.HasSdk(host));

            Directory.CreateDirectory(Path.Combine(dir.Path, "sdk", "10.0.0"));
            Assert.True(RoslynAnalyzersAdapter.HasSdk(host));
        }
        finally
        {
            Environment.SetEnvironmentVariable("DOTNET_ROOT", previous);
        }
    }
}
