using MrSecScan.Core.Engines;
using MrSecScan.Core.Fingerprinting;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;
using MrSecScan.Core.Sarif;

namespace MrSecScan.Tests;

public class WindowsPathTests
{
    [Fact]
    public void Fingerprints_match_for_windows_and_linux_paths_of_the_same_file()
    {
        using var dir = new TempDirectory();
        dir.Write("src/Db.cs", "Query(userInput);\n");
        var context = new ScanContext(dir.Path);
        var full = Path.Combine(dir.Path, "src", "Db.cs");

        var linux = Fingerprint(context, "src/Db.cs");
        foreach (var reported in new[]
        {
            @"src\Db.cs",
            full,
            full.Replace('\\', '/'),
            new Uri(full).AbsoluteUri,
        })
        {
            Assert.Equal(linux, Fingerprint(context, reported));
        }

        // A Windows checkout of the same file. Relativise must not depend on the host OS.
        var windowsRoot = @"C:\build\repo";
        foreach (var reported in new[]
        {
            @"C:\build\repo\src\Db.cs",
            "C:/build/repo/src/Db.cs",
            "c:/Build/repo/src/Db.cs",
            "file:///C:/build/repo/src/Db.cs",
            "file:///c:/build/repo/src/Db.cs",
            @"src\Db.cs",
        })
        {
            Assert.Equal("src/Db.cs", RepoPaths.Relativise(windowsRoot, RepoPaths.FromSarifUri(reported)));
        }

        var windowsPath = RepoPaths.Relativise(windowsRoot, RepoPaths.FromSarifUri("file:///C:/build/repo/src/Db.cs"));
        var windows = new Fingerprinter(dir.Path).Assign(
        [
            new RawFinding("engine", "rule-1", "message", Severity.High, new SourceLocation(windowsPath, 1), []),
        ]).Single();
        Assert.Equal(linux, windows.Fingerprint);
        Assert.Equal("src/Db.cs", windows.Raw.Location.Path);
        Assert.Equal("file:///C:/build/repo/", RepoPaths.ToFileUri(windowsRoot));
    }

    [Fact]
    public void Finds_an_engine_using_pathext_on_windows_and_the_bare_name_elsewhere()
    {
        using var dir = new TempDirectory();
        var tool = "mrsecscan-engine-probe";
        var fileName = OperatingSystem.IsWindows() ? tool + ".cmd" : tool;
        var written = dir.Write(fileName, OperatingSystem.IsWindows() ? "@echo off\r\n" : "#!/bin/sh\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(written, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        }

        var previousPath = Environment.GetEnvironmentVariable("PATH");
        var previousExt = Environment.GetEnvironmentVariable("PATHEXT");
        try
        {
            Environment.SetEnvironmentVariable("PATH", dir.Path + Path.PathSeparator + previousPath);
            if (OperatingSystem.IsWindows())
            {
                Environment.SetEnvironmentVariable("PATHEXT", ".EXE;.CMD");
            }

            var found = new ProcessRunner().FindExecutable(tool);
            Assert.NotNull(found);
            Assert.Equal(Path.GetFullPath(written), Path.GetFullPath(found), ignoreCase: OperatingSystem.IsWindows());
            Assert.Contains(
                new ProcessRunner().FindExecutables(tool),
                path => string.Equals(Path.GetFullPath(path), Path.GetFullPath(written), OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal));
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", previousPath);
            Environment.SetEnvironmentVariable("PATHEXT", previousExt);
        }
    }

    [Fact]
    public void Lists_every_matching_engine_on_path_in_order()
    {
        using var first = new TempDirectory();
        using var second = new TempDirectory();
        var tool = "mrsecscan-engine-order";
        var fileName = OperatingSystem.IsWindows() ? tool + ".cmd" : tool;
        var firstFile = first.Write(fileName, OperatingSystem.IsWindows() ? "@echo off\r\n" : "#!/bin/sh\n");
        var secondFile = second.Write(fileName, OperatingSystem.IsWindows() ? "@echo off\r\n" : "#!/bin/sh\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(firstFile, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            File.SetUnixFileMode(secondFile, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        }

        var found = ProcessRunner.FindExecutables(
            tool,
            first.Path + Path.PathSeparator + second.Path,
            OperatingSystem.IsWindows() ? ".EXE;.CMD" : null,
            OperatingSystem.IsWindows());

        Assert.Equal(2, found.Count);
        Assert.Equal(Path.GetFullPath(firstFile), Path.GetFullPath(found[0]), ignoreCase: OperatingSystem.IsWindows());
        Assert.Equal(Path.GetFullPath(secondFile), Path.GetFullPath(found[1]), ignoreCase: OperatingSystem.IsWindows());
    }

    private static string Fingerprint(ScanContext context, string reported)
    {
        var sarif = $$"""
            { "runs": [{ "tool": { "driver": { "name": "engine", "rules": [{ "id": "rule-1" }] } },
              "results": [{ "ruleId": "rule-1", "level": "error", "message": { "text": "message" },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": {{System.Text.Json.JsonSerializer.Serialize(reported)}} },
                  "region": { "startLine": 1 } } }] }] }] }
            """;
        var finding = Assert.Single(SarifImporter.Import(sarif, context, new SarifImportOptions("engine", _ => true)).Findings);
        Assert.Equal("src/Db.cs", finding.Location.Path);
        return new Fingerprinter(context.Root).Assign([finding]).Single().Fingerprint;
    }
}
