using System.Text.Json;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Processes;
using MrSecScan.Engines.Cpp;

namespace MrSecScan.Tests;

/// <summary>
/// Runs the real engines against fixtures/cpp and checks every expected finding is still reported.
/// Guards against engine upgrades or adapter changes silently losing detections.
/// </summary>
public class CppFixtureTests
{
    private static readonly string FixtureRoot = Path.Combine(Repo.Root, "fixtures", "cpp");

    [RequiresToolFact("clang-tidy")]
    public Task ClangTidy_finds_all_expected_issues() => AssertExpected(new ClangTidyAdapter(new ProcessRunner()));

    [RequiresToolFact("cppcheck")]
    public Task Cppcheck_finds_all_expected_issues() => AssertExpected(new CppcheckAdapter(new ProcessRunner()));

    private static async Task AssertExpected(IEngineAdapter engine)
    {
        var run = await engine.RunAsync(new ScanContext(FixtureRoot), CancellationToken.None);

        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(FixtureRoot, "expected.json")));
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

        Assert.True(missing.Count == 0, $"{engine.Name} missed:\n{string.Join('\n', missing)}");
    }
}
