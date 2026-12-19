using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;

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

/// <summary>A fact that is skipped when a required external tool is not on PATH.</summary>
internal sealed class RequiresToolFactAttribute : FactAttribute
{
    public RequiresToolFactAttribute(string tool)
    {
        if (new ProcessRunner().FindExecutable(tool) is null)
        {
            Skip = $"{tool} is not installed.";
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
    public string Name => name;

    public IReadOnlyCollection<string> Languages { get; } = ["test"];

    public bool Available { get; init; } = true;

    public bool IsAvailable() => Available;

    public Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken) =>
        Task.FromResult(new EngineRun(name, "1.0", findings, [], TimeSpan.Zero));
}
