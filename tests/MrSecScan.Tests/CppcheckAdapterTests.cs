using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;
using MrSecScan.Engines.Cpp;

namespace MrSecScan.Tests;

public class CppcheckAdapterTests
{
    private static readonly ScanContext Context = new("/repo");

    private const string Report = """
        Checking src/memory.cpp ...
        <?xml version="1.0" encoding="UTF-8"?>
        <results version="2">
            <cppcheck version="2.13.0"/>
            <errors>
                <error id="deallocret" severity="error" msg="Returning/dereferencing &apos;p&apos; after it is deallocated" cwe="672" file0="src/memory.cpp">
                    <location file="src/memory.cpp" line="9" column="5"/>
                    <location file="src/memory.cpp" line="8" column="5"/>
                </error>
                <error id="constVariable" severity="style" msg="Variable can be const" cwe="398">
                    <location file="/repo/src/buffers.cpp" line="12" column="9"/>
                </error>
                <error id="checkersReport" severity="information" msg="Active checkers: 100/500"/>
                <error id="noLocation" severity="error" msg="no location"/>
                <error id="arrayIndexOutOfBounds" severity="warning" msg="Out of bounds" cwe="788">
                    <location file="src/buffers.cpp" line="13"/>
                </error>
            </errors>
        </results>
        """;

    [Fact]
    public void Parses_errors_with_primary_location()
    {
        var findings = CppcheckAdapter.Parse(Report, Context);

        Assert.Equal(3, findings.Count);
        var dealloc = findings[0];
        Assert.Equal("deallocret", dealloc.RuleId);
        Assert.Equal(9, dealloc.Location.StartLine);
        Assert.Equal("src/memory.cpp", dealloc.Location.Path);
        Assert.Equal(Severity.High, dealloc.Severity);
        Assert.Equal(["CWE-672"], dealloc.Cwes);
    }

    [Fact]
    public void Relativises_absolute_paths() =>
        Assert.Equal("src/buffers.cpp", CppcheckAdapter.Parse(Report, Context)[1].Location.Path);

    [Fact]
    public void Applies_cwe_floor_and_handles_missing_column()
    {
        var oob = CppcheckAdapter.Parse(Report, Context)[2];
        Assert.Equal(Severity.High, oob.Severity);
        Assert.Null(oob.Location.StartColumn);
    }

    [Fact]
    public void Returns_empty_when_no_xml() =>
        Assert.Empty(CppcheckAdapter.Parse("cppcheck: error: no files", Context));

    [Fact]
    public void Passes_scan_files_relative_to_the_root()
    {
        var root = OperatingSystem.IsWindows() ? @"C:\repo" : "/repo";
        Assert.Equal("src/buffers.cpp", CppcheckAdapter.RelativeFile(root, Path.Combine(root, "src", "buffers.cpp")));
    }

    [Fact]
    public void Skips_a_cppcheck_that_cannot_load_std_cfg()
    {
        var runner = new ScriptedCppcheckRunner(
            broken: "/opt/strawberry/cppcheck",
            working: "/usr/bin/cppcheck");
        var adapter = new CppcheckAdapter(runner);

        Assert.True(adapter.IsAvailable());
        Assert.Equal("/usr/bin/cppcheck", adapter.FindUsableExecutable());
    }

    [Fact]
    public void Is_unavailable_when_every_cppcheck_fails_to_load_std_cfg()
    {
        var runner = new ScriptedCppcheckRunner(broken: "/opt/strawberry/cppcheck", working: null);
        var adapter = new CppcheckAdapter(runner);

        Assert.False(adapter.IsAvailable());
        Assert.Null(adapter.FindUsableExecutable());
    }

    [Fact]
    public async Task Scan_uses_the_cppcheck_that_can_load_std_cfg()
    {
        var runner = new ScriptedCppcheckRunner(
            broken: "/opt/strawberry/cppcheck",
            working: "/usr/bin/cppcheck");
        using var dir = new TempDirectory();
        dir.Write("src/memory.cpp", "int main() { return 0; }\n");

        var run = await new CppcheckAdapter(runner).RunAsync(new ScanContext(dir.Path), TestContext.Current.CancellationToken);

        Assert.Equal("2.13.0", run.EngineVersion);
        Assert.Contains("/usr/bin/cppcheck", runner.ScanStarts);
        Assert.DoesNotContain("/opt/strawberry/cppcheck", runner.ScanStarts);
        Assert.Empty(run.Warnings);
    }

    /// <summary>Stands in for a PATH that lists a cppcheck which cannot load std.cfg before a working one.</summary>
    private sealed class ScriptedCppcheckRunner(string broken, string? working) : IProcessRunner
    {
        public List<string> ScanStarts { get; } = [];

        public string? FindExecutable(string name)
        {
            var found = FindExecutables(name);
            return found.Count == 0 ? null : found[0];
        }

        public IReadOnlyList<string> FindExecutables(string name) =>
            working is null ? [broken] : [broken, working];

        public Task<ProcessResult> RunAsync(
            string fileName,
            IReadOnlyList<string> arguments,
            string workingDirectory,
            CancellationToken cancellationToken)
        {
            if (fileName == broken)
            {
                return Task.FromResult(new ProcessResult(
                    1,
                    "cppcheck: Failed to load library configuration file 'std.cfg'. File not found",
                    string.Empty));
            }

            if (arguments.Contains("--version"))
            {
                return Task.FromResult(new ProcessResult(0, "Cppcheck 2.13.0\n", string.Empty));
            }

            ScanStarts.Add(fileName);
            return Task.FromResult(new ProcessResult(
                0,
                string.Empty,
                """
                <?xml version="1.0" encoding="UTF-8"?>
                <results version="2">
                    <cppcheck version="2.13.0"/>
                    <errors>
                    </errors>
                </results>
                """));
        }
    }
}
