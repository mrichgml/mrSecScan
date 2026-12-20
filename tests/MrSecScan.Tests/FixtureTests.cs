using System.Text.Json;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Processes;
using MrSecScan.Engines.Cpp;
using MrSecScan.Engines.DotNet;
using MrSecScan.Engines.FSharp;
using MrSecScan.Engines.Java;
using MrSecScan.Engines.Opengrep;
using MrSecScan.Engines.Rust;

namespace MrSecScan.Tests;

/// <summary>
/// Runs the real engines against the fixtures and checks every expected finding is still reported.
/// Guards against engine upgrades or adapter changes silently losing detections.
/// </summary>
public class FixtureTests
{
    [RequiresToolFact(["clang-tidy"])]
    public Task ClangTidy_finds_all_expected_issues() => AssertExpected("cpp", new ClangTidyAdapter(new ProcessRunner()));

    [RequiresToolFact(["cppcheck"])]
    public Task Cppcheck_finds_all_expected_issues() => AssertExpected("cpp", new CppcheckAdapter(new ProcessRunner()));

    [RequiresToolFact(["dotnet"])]
    public Task Roslyn_finds_all_expected_issues() => AssertExpected("csharp", new RoslynAnalyzersAdapter(new ProcessRunner()));

    [RequiresToolFact(["mrsecscan-spotbugs", "mvn"])]
    public Task SpotBugs_finds_all_expected_issues() => AssertExpected("java", new SpotBugsAdapter(new ProcessRunner()));

    [RequiresToolFact(["mrsecscan-pmd"])]
    public Task Pmd_finds_all_expected_issues() => AssertExpected("java", new PmdAdapter(new ProcessRunner()));

    [RequiresToolFact(["cargo"])]
    public Task Clippy_finds_all_expected_issues() => AssertExpected("rust", new ClippyAdapter(new ProcessRunner()));

    [RequiresToolFact(["dotnet-fsharplint"])]
    public Task FSharpLint_finds_all_expected_issues() => AssertExpected("fsharp", new FSharpLintAdapter(new ProcessRunner()));

    [RequiresToolTheory("opengrep")]
    [InlineData("cpp")]
    [InlineData("csharp")]
    [InlineData("java")]
    [InlineData("rust")]
    public Task Opengrep_finds_all_expected_issues(string fixture) =>
        AssertExpected(fixture, new OpengrepAdapter(new ProcessRunner(), Path.Combine(Repo.Root, "rules", "opengrep")));

    private static async Task AssertExpected(string fixture, IEngineAdapter engine)
    {
        var fixtureRoot = Path.Combine(Repo.Root, "fixtures", fixture);
        var run = await engine.RunAsync(new ScanContext(fixtureRoot), TestContext.Current.CancellationToken);

        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(fixtureRoot, "expected.json")));
        var expected = doc.RootElement.GetProperty("expected").EnumerateArray()
            .Where(e => e.GetProperty("engine").GetString() == engine.Name)
            .ToList();
        Assert.NotEmpty(expected);

        var missing = expected
            .Where(e => !run.Findings.Any(f =>
                f.RuleId == e.GetProperty("ruleId").GetString()
                && f.Location.Path == e.GetProperty("path").GetString()
                && f.Location.StartLine == e.GetProperty("line").GetInt32()
                && f.Cwes.Contains(e.GetProperty("cwe").GetString()!)))
            .Select(e => e.ToString())
            .ToList();

        var actual = string.Join('\n', run.Findings.Select(f => $"{f.RuleId} {f.Location.Path}:{f.Location.StartLine}"));
        Assert.True(missing.Count == 0, $"{engine.Name} missed:\n{string.Join('\n', missing)}\nReported:\n{actual}\nWarnings:\n{string.Join('\n', run.Warnings)}");
    }
}
