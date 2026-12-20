using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Engines.Cpp;

namespace MrSecScan.Tests;

public class ClangTidyAdapterTests
{
    private static readonly ScanContext Context = new("/repo");

    [Fact]
    public void Parses_warning_lines_and_ignores_notes()
    {
        const string output = """
            /repo/src/a.cpp:7:5: warning: Call to function 'strcpy' is insecure. CWE-119 [clang-analyzer-security.insecureAPI.strcpy]
                7 |     strcpy(name, input);
                  |     ^~~~~~
            /repo/src/a.cpp:6:5: note: 'name' declared here
            /repo/src/b.cpp:9:12: warning: Use of memory after it is freed [clang-analyzer-unix.Malloc]
            """;

        var findings = ClangTidyAdapter.Parse(output, Context);

        Assert.Equal(2, findings.Count);
        var strcpy = findings[0];
        Assert.Equal("src/a.cpp", strcpy.Location.Path);
        Assert.Equal(7, strcpy.Location.StartLine);
        Assert.Equal(5, strcpy.Location.StartColumn);
        Assert.Equal(["CWE-120", "CWE-119"], strcpy.Cwes);
        Assert.Equal(Severity.High, strcpy.Severity);
        Assert.Equal(["CWE-416"], findings[1].Cwes);
    }

    [Fact]
    public void Deduplicates_repeated_header_diagnostics()
    {
        const string output = """
            /repo/inc/h.hpp:3:1: warning: Potential leak of memory pointed to by 'p' [clang-analyzer-unix.Malloc]
            /repo/inc/h.hpp:3:1: warning: Potential leak of memory pointed to by 'p' [clang-analyzer-unix.Malloc]
            """;

        var finding = Assert.Single(ClangTidyAdapter.Parse(output, Context));
        Assert.Equal(["CWE-401"], finding.Cwes);
    }

    [Fact]
    public void Uses_first_rule_when_several_aliases_are_listed()
    {
        const string output = "/repo/a.cpp:1:1: warning: msg [cert-msc30-c,cert-msc50-cpp]";
        Assert.Equal("cert-msc30-c", Assert.Single(ClangTidyAdapter.Parse(output, Context)).RuleId);
    }

    [Theory]
    [InlineData("cert-env33-c", "warning", Severity.Medium)]
    [InlineData("clang-analyzer-core.NullDereference", "warning", Severity.High)]
    [InlineData("bugprone-branch-clone", "warning", Severity.Low)]
    [InlineData("bugprone-branch-clone", "error", Severity.High)]
    public void Base_severity(string rule, string kind, Severity expected) =>
        Assert.Equal(expected, ClangTidyAdapter.BaseSeverity(rule, kind));

    [Fact]
    public void Command_processor_is_raised_by_cwe_floor()
    {
        var finding = Assert.Single(ClangTidyAdapter.Parse("/repo/c.cpp:7:5: warning: calling 'system' uses a command processor [cert-env33-c]", Context));
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Equal(["CWE-78"], finding.Cwes);
    }

    [Fact]
    public void Parses_a_windows_drive_path()
    {
        const string output = @"D:\a\repo\src\buffers.cpp:7:5: warning: Call to function 'strcpy' is insecure [clang-analyzer-security.insecureAPI.strcpy]";
        var finding = Assert.Single(ClangTidyAdapter.Parse(output, new ScanContext(@"D:\a\repo")));
        Assert.Equal("src/buffers.cpp", finding.Location.Path);
        Assert.Equal(7, finding.Location.StartLine);
    }

    [Fact]
    public void Parses_version() =>
        Assert.Equal("18.1.3", ClangTidyAdapter.ParseVersion("Ubuntu LLVM version 18.1.3\n  Optimized build."));
}
