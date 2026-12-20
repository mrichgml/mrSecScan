using MrSecScan.Cli;
using MrSecScan.Core.Model;

namespace MrSecScan.Tests;

public class CliAppTests
{
    private static RawFinding Finding(Severity severity) =>
        new("fake", "rule", "msg", severity, new SourceLocation("a.cpp", 1), []);

    private static async Task<(int Code, string Out, string Err)> Run(string[] args, params Core.Engines.IEngineAdapter[] engines)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var code = await CliApp.RunAsync(args, output, error, engines, TestContext.Current.CancellationToken);
        return (code, output.ToString(), error.ToString());
    }

    [Fact]
    public async Task Scan_writes_sarif_and_passes_below_threshold()
    {
        using var dir = new TempDirectory();
        var sarif = Path.Combine(dir.Path, "out.sarif");

        var (code, output, _) = await Run(["scan", dir.Path, "-o", sarif, "--fail-on", "high"], new FakeEngine("fake", Finding(Severity.Medium)));

        Assert.Equal(CliApp.ExitOk, code);
        Assert.True(File.Exists(sarif));
        Assert.Contains("Total: 1", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scan_fails_at_threshold()
    {
        using var dir = new TempDirectory();
        var (code, _, error) = await Run(["scan", dir.Path, "-o", Path.Combine(dir.Path, "o.sarif"), "--fail-on", "high"], new FakeEngine("fake", Finding(Severity.High)));

        Assert.Equal(CliApp.ExitPolicyFailed, code);
        Assert.Contains("Failing", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unknown_engine_is_usage_error()
    {
        using var dir = new TempDirectory();
        var (code, _, error) = await Run(["scan", dir.Path, "-e", "nope"], new FakeEngine("fake"));

        Assert.Equal(CliApp.ExitUsage, code);
        Assert.Contains("nope", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_engine_is_reported_not_fatal()
    {
        using var dir = new TempDirectory();
        var (code, _, error) = await Run(["scan", dir.Path, "-o", Path.Combine(dir.Path, "o.sarif")], new FakeEngine("fake") { Available = false });

        Assert.Equal(CliApp.ExitOk, code);
        Assert.Contains("not installed", error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--fail-on", "bogus")]
    [InlineData("--unknown")]
    public async Task Bad_options_are_usage_errors(params string[] extra)
    {
        using var dir = new TempDirectory();
        var (code, _, _) = await Run(["scan", dir.Path, .. extra], new FakeEngine("fake"));
        Assert.Equal(CliApp.ExitUsage, code);
    }

    [Fact]
    public async Task Engines_command_lists_status()
    {
        var (code, output, _) = await Run(["engines"], new FakeEngine("fake"), new FakeEngine("other") { Available = false });

        Assert.Equal(CliApp.ExitOk, code);
        Assert.Contains("not installed", output, StringComparison.Ordinal);
    }
}

public class CliSbomTests
{
    [Fact]
    public async Task Writes_sbom_and_reports_minimum_elements()
    {
        using var dir = new TempDirectory();
        var sbom = Path.Combine(dir.Path, "bom.json");
        var engine = new FakeEngine("inventory")
        {
            Components = [new Component("pkg:maven/g/a@1", "Maven", "g", "a", "1", "pom.xml", [], [])],
        };
        using var output = new StringWriter();
        using var error = new StringWriter();

        var code = await CliApp.RunAsync(["scan", dir.Path, "-o", Path.Combine(dir.Path, "o.sarif"), "--sbom", sbom], output, error, [engine], TestContext.Current.CancellationToken);

        Assert.Equal(CliApp.ExitOk, code);
        Assert.Contains("\"purl\": \"pkg:maven/g/a@1\"", await File.ReadAllTextAsync(sbom, TestContext.Current.CancellationToken), StringComparison.Ordinal);
        Assert.Contains("[gap] Dependency relationship", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Writes_an_spdx_sbom_when_asked()
    {
        using var dir = new TempDirectory();
        var sbom = Path.Combine(dir.Path, "bom.spdx.json");
        var engine = new FakeEngine("inventory")
        {
            Components = [new Component("pkg:maven/g/a@1", "Maven", "g", "a", "1", "pom.xml", [], ["MIT"])],
        };
        using var output = new StringWriter();
        using var error = new StringWriter();

        var code = await CliApp.RunAsync(
            ["scan", dir.Path, "-o", Path.Combine(dir.Path, "o.sarif"), "--sbom", sbom, "--sbom-format", "spdx"],
            output,
            error,
            [engine],
            TestContext.Current.CancellationToken);

        Assert.Equal(CliApp.ExitOk, code);
        var json = await File.ReadAllTextAsync(sbom, TestContext.Current.CancellationToken);
        Assert.Contains("\"spdxVersion\": \"SPDX-2.3\"", json, StringComparison.Ordinal);
        Assert.Contains("pkg:maven/g/a@1", json, StringComparison.Ordinal);
        OfficialSchemas.AssertValid(OfficialSchemas.Spdx, json);
    }

    [Fact]
    public async Task Sbom_format_without_sbom_is_a_usage_error()
    {
        using var dir = new TempDirectory();
        using var output = new StringWriter();
        using var error = new StringWriter();

        var code = await CliApp.RunAsync(
            ["scan", dir.Path, "-o", Path.Combine(dir.Path, "o.sarif"), "--sbom-format", "spdx"],
            output,
            error,
            [new FakeEngine("x")],
            TestContext.Current.CancellationToken);

        Assert.Equal(CliApp.ExitUsage, code);
        Assert.Contains("--sbom-format needs --sbom", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Strict_fails_on_engine_warnings()
    {
        using var dir = new TempDirectory();
        var engine = new FakeEngine("sca") { Warnings = ["could not reach database"] };
        using var output = new StringWriter();
        using var error = new StringWriter();

        var code = await CliApp.RunAsync(["scan", dir.Path, "-o", Path.Combine(dir.Path, "o.sarif"), "--strict"], output, error, [engine], TestContext.Current.CancellationToken);

        Assert.Equal(CliApp.ExitPolicyFailed, code);
    }

    [Fact]
    public async Task Bad_licence_policy_is_usage_error()
    {
        using var dir = new TempDirectory();
        var policy = dir.Write("p.yaml", "version: 9");
        using var output = new StringWriter();
        using var error = new StringWriter();

        var code = await CliApp.RunAsync(["scan", dir.Path, "--licence-policy", policy], output, error, [new FakeEngine("x")], TestContext.Current.CancellationToken);

        Assert.Equal(CliApp.ExitUsage, code);
        Assert.Contains("licence policy", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Licence_findings_can_fail_the_gate_or_be_turned_off()
    {
        using var dir = new TempDirectory();
        var engine = new FakeEngine("inventory")
        {
            Components = [new Component("pkg:maven/g/a@1", "Maven", "g", "a", "1", "pom.xml", [], ["AGPL-3.0-only"])],
        };
        using var output = new StringWriter();
        using var error = new StringWriter();
        var sarif = Path.Combine(dir.Path, "o.sarif");

        Assert.Equal(CliApp.ExitPolicyFailed, await CliApp.RunAsync(["scan", dir.Path, "-o", sarif, "--fail-on", "high"], output, error, [engine], TestContext.Current.CancellationToken));
        Assert.Contains("licence-forbidden", await File.ReadAllTextAsync(sarif, TestContext.Current.CancellationToken), StringComparison.Ordinal);
        Assert.Equal(CliApp.ExitOk, await CliApp.RunAsync(["scan", dir.Path, "-o", sarif, "--fail-on", "high", "--no-licence-check"], output, error, [engine], TestContext.Current.CancellationToken));
    }
}
