using MrSecScan.Core.Fingerprinting;
using MrSecScan.Core.Model;

namespace MrSecScan.Tests;

public class FingerprinterTests
{
    private static RawFinding At(string path, int line, string rule = "rule-1") =>
        new("engine", rule, "message", Severity.High, new SourceLocation(path, line), []);

    [Fact]
    public void Fingerprint_survives_reformatting_and_line_shift()
    {
        using var before = new TempDirectory();
        before.Write("a.cpp", "int x;\nstrcpy(a, b);\n");
        using var after = new TempDirectory();
        after.Write("a.cpp", "// new header comment\nint x;\n\n   strcpy( a,b ); /* moved */\n");

        var first = new Fingerprinter(before.Path).Assign([At("a.cpp", 2)]).Single();
        var second = new Fingerprinter(after.Path).Assign([At("a.cpp", 4)]).Single();

        Assert.Equal(first.Fingerprint, second.Fingerprint);
    }

    [Fact]
    public void Fingerprint_changes_when_code_changes()
    {
        using var before = new TempDirectory();
        before.Write("a.cpp", "strcpy(a, b);\n");
        using var after = new TempDirectory();
        after.Write("a.cpp", "strcpy(a, c);\n");

        Assert.NotEqual(
            new Fingerprinter(before.Path).Assign([At("a.cpp", 1)]).Single().Fingerprint,
            new Fingerprinter(after.Path).Assign([At("a.cpp", 1)]).Single().Fingerprint);
    }

    [Fact]
    public void Identical_lines_get_distinct_fingerprints()
    {
        using var dir = new TempDirectory();
        dir.Write("a.cpp", "free(p);\nfree(p);\n");

        var findings = new Fingerprinter(dir.Path).Assign([At("a.cpp", 2), At("a.cpp", 1)]);

        Assert.Equal(2, findings.Select(f => f.Fingerprint).Distinct().Count());
        Assert.Equal(findings[0].SnippetHash, findings[1].SnippetHash);
    }

    [Fact]
    public void Different_rules_on_same_line_differ()
    {
        using var dir = new TempDirectory();
        dir.Write("a.cpp", "free(p);\n");

        var findings = new Fingerprinter(dir.Path).Assign([At("a.cpp", 1, "r1"), At("a.cpp", 1, "r2")]);

        Assert.NotEqual(findings[0].Fingerprint, findings[1].Fingerprint);
    }

    [Theory]
    [InlineData("  strcpy( a , b ); // comment", "strcpy(a,b);")]
    [InlineData("x = /* inline */ 1;", "x=1;")]
    [InlineData("\t\t", "")]
    public void Normalise_strips_whitespace_and_comments(string input, string expected) =>
        Assert.Equal(expected, Fingerprinter.Normalise(input));

    [Fact]
    public void Missing_file_does_not_throw()
    {
        using var dir = new TempDirectory();
        var finding = new Fingerprinter(dir.Path).Assign([At("missing.cpp", 3)]).Single();
        Assert.Matches("^[a-f0-9]{64}$", finding.Fingerprint);
    }
}
