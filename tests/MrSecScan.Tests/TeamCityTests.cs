using MrSecScan.Cli;
using MrSecScan.Core.Model;
using MrSecScan.Core.Reporting;

namespace MrSecScan.Tests;

public class TeamCityTests
{
    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("it's [a] |test|", "it|'s |[a|] ||test||")]
    [InlineData("line1\nline2\r", "line1|nline2|r")]
    [InlineData("café", "caf|0x00e9")]
    public void Escapes_values(string input, string expected) =>
        Assert.Equal(expected, TeamCityMessages.Escape(input));

    [Theory]
    [InlineData(Severity.Critical, "ERROR")]
    [InlineData(Severity.High, "ERROR")]
    [InlineData(Severity.Medium, "WARNING")]
    [InlineData(Severity.Low, "WEAK WARNING")]
    [InlineData(Severity.Info, "INFO")]
    public void Maps_severity_to_inspection_severity(Severity severity, string expected) =>
        Assert.Equal(expected, TeamCityMessages.InspectionSeverity(severity));

    [Fact]
    public void Scan_messages_declare_each_rule_once_and_report_every_finding()
    {
        var a = new RawFinding("cppcheck", "nullPointer", "Null pointer 'p'", Severity.High, new SourceLocation("src/a.cpp", 12), ["CWE-476"]);
        var b = a with { Location = new SourceLocation("src/b.cpp", 3) };
        var c = new RawFinding("pmd", "HardCodedCryptoKey", "Key", Severity.Medium, new SourceLocation("src/K.java", 7), []);
        var now = DateTimeOffset.UtcNow;
        var result = new ScanResult("/repo", now, now,
            [new EngineRun("cppcheck", "2.13", [a, b], [], TimeSpan.Zero), new EngineRun("pmd", "7", [c], [], TimeSpan.Zero)],
            [new Finding(a, new string('1', 64), ""), new Finding(b, new string('2', 64), ""), new Finding(c, new string('3', 64), "")]);

        var lines = TeamCityMessages.ForScan(result, ["/out/mrsecscan.sarif"]);

        Assert.Equal(2, lines.Count(l => l.StartsWith("##teamcity[inspectionType ", StringComparison.Ordinal)));
        Assert.Contains("##teamcity[inspectionType id='cppcheck:nullPointer' name='nullPointer' category='mrSecScan code: cppcheck' description='nullPointer (CWE-476) reported by cppcheck.']", lines);
        Assert.Contains("##teamcity[inspection typeId='cppcheck:nullPointer' message='|[high|] Null pointer |'p|'' file='src/a.cpp' line='12' SEVERITY='ERROR']", lines);
        Assert.Equal(3, lines.Count(l => l.StartsWith("##teamcity[inspection ", StringComparison.Ordinal)));
        Assert.Contains("##teamcity[buildStatisticValue key='mrsecscan.findings.total' value='3']", lines);
        Assert.Contains("##teamcity[buildStatisticValue key='mrsecscan.findings.high' value='2']", lines);
        Assert.Contains("##teamcity[buildStatisticValue key='mrsecscan.findings.critical' value='0']", lines);
        Assert.Contains("##teamcity[publishArtifacts '/out/mrsecscan.sarif']", lines);
    }

    [Fact]
    public void Build_problem_identity_is_limited_to_60_characters()
    {
        var message = TeamCityMessages.BuildProblem("x", new string('a', 80));
        Assert.Contains("identity='" + new string('a', 59) + "|0x2026'", message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, new[] { "scan", "." }, false)]
    [InlineData("2026.3", new[] { "scan", "." }, true)]
    [InlineData("2026.3", new[] { "upload", "x.sarif" }, true)]
    [InlineData("2026.3", new[] { "scan", ".", "--no-teamcity" }, false)]
    [InlineData("2026.3", new[] { "engines" }, false)]
    public void TeamCity_output_is_on_by_default_inside_TeamCity(string? version, string[] args, bool expected) =>
        Assert.Equal(expected, CliApp.WithTeamCityDefault(args, version).Contains("--teamcity"));

    [Fact]
    public async Task Scan_with_teamcity_prints_messages_and_a_build_problem_at_the_threshold()
    {
        using var dir = new TempDirectory();
        var finding = new RawFinding("fake", "rule", "msg", Severity.High, new SourceLocation("a.cpp", 1), []);
        using var output = new StringWriter();
        using var error = new StringWriter();

        var code = await CliApp.RunAsync(["scan", dir.Path, "-o", Path.Combine(dir.Path, "o.sarif"), "--fail-on", "high", "--teamcity"],
            output, error, [new FakeEngine("fake", finding)], TestContext.Current.CancellationToken);

        Assert.Equal(CliApp.ExitPolicyFailed, code);
        var text = output.ToString();
        Assert.Contains("##teamcity[inspection typeId='fake:rule'", text, StringComparison.Ordinal);
        Assert.Contains("##teamcity[buildProblem description='mrSecScan: 1 finding(s) at or above high severity.' identity='mrsecscan_fail_on_high']", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scan_without_teamcity_prints_no_service_messages()
    {
        using var dir = new TempDirectory();
        using var output = new StringWriter();
        await CliApp.RunAsync(["scan", dir.Path, "-o", Path.Combine(dir.Path, "o.sarif")], output, TextWriter.Null,
            [new FakeEngine("fake", new RawFinding("fake", "rule", "msg", Severity.High, new SourceLocation("a.cpp", 1), []))], TestContext.Current.CancellationToken);
        Assert.DoesNotContain("##teamcity", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Meta_runner_sends_the_branch_parameter_and_the_vcs_revision()
    {
        var xml = File.ReadAllText(FindRepoFile("deploy/teamcity/mrSecScan_Scan.xml"));
        Assert.Contains("name=\"mrsecscan.branch\" value=\"%teamcity.build.branch%\"", xml, StringComparison.Ordinal);
        Assert.Contains("--branch \"%mrsecscan.branch%\"", xml, StringComparison.Ordinal);
        Assert.Contains("--commit \"%build.vcs.number%\"", xml, StringComparison.Ordinal);
        Assert.Contains("--fail-on-new", xml, StringComparison.Ordinal);
        Assert.Contains("name=\"mrsecscan.shelvedChangelist\" value=\"\"", xml, StringComparison.Ordinal);
        Assert.Contains("--branch \"shelf/$shelf\"", xml, StringComparison.Ordinal);
        Assert.Contains("--commit \"$shelf\"", xml, StringComparison.Ordinal);
        Assert.DoesNotContain("--branch \"%teamcity.build.branch%\"", xml, StringComparison.Ordinal);
    }

    private static string FindRepoFile(string relative)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null)
        {
            var candidate = Path.Combine(directory.FullName, relative);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        throw new FileNotFoundException(relative);
    }
}
