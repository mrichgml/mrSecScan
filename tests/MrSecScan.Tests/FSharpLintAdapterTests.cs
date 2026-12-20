using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Engines.FSharp;

namespace MrSecScan.Tests;

public class FSharpLintAdapterTests
{
    private static readonly ScanContext Context = new("/repo");

    private const string Output = """
        Running FSharpLint with 99 rules (44 enabled, 55 disabled)...
        /repo/Library.fs(4,9,4,20):FSharpLint warning FL0072: Bad usage of failwith: consider using a non-empty error message as parameter.
        /repo/Library.fs(7,9,7,30):FSharpLint warning FL0016: 
        /repo/Library.fs(12,9,12,18):FSharpLint warning FL0036: Consider changing `ExampleInterface` to be prefixed with `I`.
        /repo/obj/Debug/net10.0/VulnerableApp.AssemblyInfo.fs(1,1,1,2):FSharpLint warning FL0072: generated
        /outside/Other.fs(1,1,1,2):FSharpLint warning FL0073: Rather use reraise() instead of using raise with the same captured exception.
        not a warning
        """;

    [Fact]
    public void Parses_security_rules_and_ignores_style_and_generated_files()
    {
        var findings = FSharpLintAdapter.Parse(Output, Context);

        Assert.Equal(2, findings.Count);
        var empty = findings[0];
        Assert.Equal("fsharplint", empty.Engine);
        Assert.Equal("FL0072", empty.RuleId);
        Assert.Equal("Library.fs", empty.Location.Path);
        Assert.Equal(4, empty.Location.StartLine);
        Assert.Equal(9, empty.Location.StartColumn);
        Assert.Equal(["CWE-755"], empty.Cwes);
        Assert.Equal(Severity.Medium, empty.Severity);

        var extra = findings[1];
        Assert.Equal("FL0016", extra.RuleId);
        Assert.Equal("failwith was passed more than one argument.", extra.Message);
        Assert.Equal(["CWE-685"], extra.Cwes);
    }

    [Fact]
    public void Deduplicates_repeated_diagnostics()
    {
        const string duplicated = """
            /repo/Library.fs(20,9,20,18):FSharpLint warning FL0066: Use of partial function 'List.head'.
            /repo/Library.fs(20,9,20,18):FSharpLint warning FL0066: Use of partial function 'List.head'.
            """;

        var finding = Assert.Single(FSharpLintAdapter.Deduplicate(FSharpLintAdapter.Parse(duplicated, Context)));
        Assert.Equal("FL0066", finding.RuleId);
        Assert.Equal(["CWE-754"], finding.Cwes);
    }

    [Fact]
    public void Command_uses_msbuild_format_and_optional_config()
    {
        Assert.Equal(
            ["--format", "msbuild", "lint", "--lint-config", "/cfg/fsharplint.json", "/repo/App.fsproj"],
            FSharpLintAdapter.BuildArguments("/repo/App.fsproj", "/cfg/fsharplint.json"));
        Assert.Equal(
            ["--format", "msbuild", "lint", "/repo/App.fsproj"],
            FSharpLintAdapter.BuildArguments("/repo/App.fsproj", null));
    }

    [Fact]
    public void Parses_version() =>
        Assert.Equal("0.27.2", FSharpLintAdapter.ParseVersion("Current version: 0.27.2+55b206b7b5b008bbee412ef077d121d40c84c68b"));

    [Fact]
    public void Discovers_root_solution_once_otherwise_projects()
    {
        using var withSolution = new TempDirectory();
        withSolution.Write("App.slnx", "<Solution />");
        withSolution.Write("src/App.fsproj", "<Project />");
        var solutionTargets = FSharpProjects.Discover(withSolution.Path);
        Assert.Single(solutionTargets);
        Assert.EndsWith("App.slnx", solutionTargets[0].Path, StringComparison.Ordinal);

        using var projectsOnly = new TempDirectory();
        projectsOnly.Write("src/App.fsproj", "<Project />");
        projectsOnly.Write("src/Library.fs", "module Library");
        projectsOnly.Write("src/obj/Generated.fsproj", "<Project />");
        var projectTargets = FSharpProjects.Discover(projectsOnly.Path);
        Assert.Single(projectTargets);
        Assert.EndsWith("App.fsproj", projectTargets[0].Path, StringComparison.Ordinal);
    }
}
