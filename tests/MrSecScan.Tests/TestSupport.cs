using System.Runtime.CompilerServices;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;
using MrSecScan.Engines.Cpp;

namespace MrSecScan.Tests;

internal static class Repo
{
    public static string Root { get; } = FindRoot();

    private static string FindRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "MrSecScan.slnx")))
        {
            dir = Path.GetDirectoryName(dir);
        }

        return dir ?? throw new InvalidOperationException("Repository root not found.");
    }
}

/// <summary>
/// A fact that is skipped when a required external tool is not on PATH.
/// Set MRSECSCAN_REQUIRE_ALL_ENGINES=1 (as CI does) to run it anyway, so a missing tool fails instead of skipping.
/// </summary>
internal sealed class RequiresToolFactAttribute : FactAttribute
{
    public RequiresToolFactAttribute(
        string[] tools,
        [CallerFilePath] string? sourceFilePath = null,
        [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        if (Environment.GetEnvironmentVariable("MRSECSCAN_REQUIRE_ALL_ENGINES") == "1")
        {
            return;
        }

        var runner = new ProcessRunner();
        var missing = tools.Where(t => !ToolInstalled(runner, t)).ToList();
        if (missing.Count > 0)
        {
            Skip = $"Not installed: {string.Join(", ", missing)}.";
        }
    }

    internal static bool ToolInstalled(ProcessRunner runner, string tool) =>
        tool == "cppcheck"
            ? new CppcheckAdapter(runner).IsAvailable()
            : runner.FindExecutable(tool) is not null;
}

/// <summary>The theory form of <see cref="RequiresToolFactAttribute"/>.</summary>
internal sealed class RequiresToolTheoryAttribute : TheoryAttribute
{
    public RequiresToolTheoryAttribute(
        string tool,
        [CallerFilePath] string? sourceFilePath = null,
        [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        string[] tools = [tool];
        if (Environment.GetEnvironmentVariable("MRSECSCAN_REQUIRE_ALL_ENGINES") == "1")
        {
            return;
        }

        var runner = new ProcessRunner();
        var missing = tools.Where(t => !RequiresToolFactAttribute.ToolInstalled(runner, t)).ToList();
        if (missing.Count > 0)
        {
            Skip = $"Not installed: {string.Join(", ", missing)}.";
        }
    }
}

/// <summary>A fact that needs internet access (OSV.dev). Runs only when MRSECSCAN_ONLINE=1 or in CI.</summary>
internal sealed class RequiresOnlineFactAttribute : FactAttribute
{
    public RequiresOnlineFactAttribute(
        string tool,
        [CallerFilePath] string? sourceFilePath = null,
        [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        var ci = Environment.GetEnvironmentVariable("MRSECSCAN_REQUIRE_ALL_ENGINES") == "1";
        if (ci)
        {
            return;
        }

        if (Environment.GetEnvironmentVariable("MRSECSCAN_ONLINE") != "1")
        {
            Skip = "Needs network access; set MRSECSCAN_ONLINE=1.";
        }
        else if (new ProcessRunner().FindExecutable(tool) is null)
        {
            Skip = $"Not installed: {tool}.";
        }
    }
}

internal sealed class TempDirectory : IDisposable
{
    public TempDirectory()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "mrsecscan-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public string Write(string relative, string content)
    {
        var full = System.IO.Path.Combine(Path, relative);
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
        return full;
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Path, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}

internal sealed class FakeEngine(string name, params RawFinding[] findings) : IEngineAdapter
{
    public IReadOnlyList<Component>? Components { get; init; }

    public IReadOnlyList<string> Warnings { get; init; } = [];

    public string Name => name;

    public IReadOnlyCollection<string> Languages { get; } = ["test"];

    public bool Available { get; init; } = true;

    public bool IsAvailable() => Available;

    public Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken) =>
        Task.FromResult(new EngineRun(name, "1.0", findings, Warnings, TimeSpan.Zero, Components));
}
