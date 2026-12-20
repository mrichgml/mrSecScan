using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Engines.Rust;

namespace MrSecScan.Tests;

public class ClippyAdapterTests
{
    private static readonly ScanContext Context = new("/repo");

    private const string Output = """
        {"reason":"compiler-artifact","package_id":"demo"}
        {"reason":"compiler-message","message":{"level":"warning","message":"constant `X` is never used","code":{"code":"dead_code"},"spans":[{"file_name":"src/lib.rs","is_primary":true,"line_start":3,"column_start":7}]}}
        {"reason":"compiler-message","message":{"level":"warning","message":"usage of `mem::forget` on `Drop` type","code":{"code":"clippy::mem_forget"},"spans":[{"file_name":"src/lib.rs","is_primary":true,"line_start":12,"column_start":5}]}}
        {"reason":"compiler-message","message":{"level":"warning","message":"used `unwrap()` on an `Option` value","code":{"code":"clippy::unwrap_used"},"spans":[{"file_name":"/repo/src/lib.rs","is_primary":true,"line_start":16,"column_start":5}]}}
        {"reason":"compiler-message","message":{"level":"warning","message":"needless_return","code":{"code":"clippy::needless_return"},"spans":[{"file_name":"src/lib.rs","is_primary":true,"line_start":20,"column_start":5}]}}
        {"reason":"compiler-message","message":{"level":"note","message":"see here","code":{"code":"clippy::mem_forget"},"spans":[{"file_name":"src/lib.rs","is_primary":true,"line_start":12,"column_start":5}]}}
        not json
        """;

    [Fact]
    public void Parses_security_lints_and_ignores_style_and_notes()
    {
        var findings = ClippyAdapter.Parse(Output, Context, "/repo");

        Assert.Equal(2, findings.Count);
        var forget = findings[0];
        Assert.Equal("clippy", forget.Engine);
        Assert.Equal("clippy::mem_forget", forget.RuleId);
        Assert.Equal("src/lib.rs", forget.Location.Path);
        Assert.Equal(12, forget.Location.StartLine);
        Assert.Equal(5, forget.Location.StartColumn);
        Assert.Equal(["CWE-401"], forget.Cwes);
        Assert.Equal(Severity.Medium, forget.Severity);

        var unwrap = findings[1];
        Assert.Equal("clippy::unwrap_used", unwrap.RuleId);
        Assert.Equal("src/lib.rs", unwrap.Location.Path);
        Assert.Equal(["CWE-754"], unwrap.Cwes);
    }

    [Fact]
    public void Deduplicates_repeated_all_targets_diagnostics()
    {
        const string duplicated = """
            {"reason":"compiler-message","message":{"level":"warning","message":"indexing may panic","code":{"code":"clippy::indexing_slicing"},"spans":[{"file_name":"src/lib.rs","is_primary":true,"line_start":20,"column_start":5}]}}
            {"reason":"compiler-message","message":{"level":"warning","message":"indexing may panic","code":{"code":"clippy::indexing_slicing"},"spans":[{"file_name":"src/lib.rs","is_primary":true,"line_start":20,"column_start":5}]}}
            """;

        var finding = Assert.Single(ClippyAdapter.Parse(duplicated, Context, "/repo"));
        Assert.Equal("clippy::indexing_slicing", finding.RuleId);
        Assert.Equal(["CWE-129"], finding.Cwes);
    }

    [Fact]
    public void Drops_diagnostics_outside_the_scan_root()
    {
        const string outside = """
            {"reason":"compiler-message","message":{"level":"warning","message":"usage of `mem::forget` on `Drop` type","code":{"code":"clippy::mem_forget"},"spans":[{"file_name":"/usr/local/cargo/registry/src/foo.rs","is_primary":true,"line_start":1,"column_start":1}]}}
            """;

        Assert.Empty(ClippyAdapter.Parse(outside, Context, "/repo"));
    }

    [Fact]
    public void Command_uses_json_and_enables_security_lints()
    {
        var args = ClippyAdapter.BuildArguments("/repo/Cargo.toml", locked: true);
        Assert.Equal(["clippy", "--manifest-path", "/repo/Cargo.toml", "--all-targets", "--message-format=json", "--locked", "--"], args.Take(7));
        Assert.Contains("clippy::mem_forget", args);
        Assert.Contains("clippy::unwrap_used", args);
        Assert.DoesNotContain("--locked", ClippyAdapter.BuildArguments("/repo/Cargo.toml", locked: false));
    }

    [Fact]
    public void Parses_version() =>
        Assert.Equal("0.1.100", ClippyAdapter.ParseVersion("clippy 0.1.100 (20ddd01716 2026-11-25)"));

    [Fact]
    public void Discovers_workspace_once_and_standalone_packages()
    {
        using var dir = new TempDirectory();
        dir.Write("Cargo.toml", "[workspace]\nmembers = [\"crate-a\"]\n");
        dir.Write("crate-a/Cargo.toml", "[package]\nname = \"a\"\nversion = \"0.1.0\"\n");
        dir.Write("standalone/Cargo.toml", "[package]\nname = \"s\"\nversion = \"0.1.0\"\n");
        dir.Write("crate-a/target/Cargo.toml", "[package]\nname = \"ignored\"\nversion = \"0.1.0\"\n");

        var projects = RustProjects.Discover(dir.Path);

        Assert.Equal(2, projects.Count);
        Assert.Contains(projects, p => p.Directory == dir.Path);
        Assert.Contains(projects, p => p.Directory.EndsWith("standalone", StringComparison.Ordinal));
        Assert.DoesNotContain(projects, p => p.Directory.EndsWith("crate-a", StringComparison.Ordinal));
    }
}
