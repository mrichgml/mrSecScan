using MrSecScan.Core.Model;

namespace MrSecScan.Core.Engines;

/// <summary>
/// Wraps one external analysis engine. Engines always run as separate processes
/// (see docs/open-source-policy.md), never linked in.
/// </summary>
public interface IEngineAdapter
{
    /// <summary>Stable engine name used in results and on the command line.</summary>
    string Name { get; }

    /// <summary>Languages this engine analyses, e.g. "cpp".</summary>
    IReadOnlyCollection<string> Languages { get; }

    /// <summary>True if the engine executable is installed.</summary>
    bool IsAvailable();

    Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken);
}

/// <param name="Root">Absolute path of the directory being scanned.</param>
/// <param name="CompileCommandsDirectory">Directory holding compile_commands.json, if any.</param>
public sealed record ScanContext(string Root, string? CompileCommandsDirectory = null)
{
    /// <summary>Converts an engine-reported path to a root-relative path with forward slashes.</summary>
    public string Relativise(string path)
    {
        var full = Path.GetFullPath(Path.IsPathRooted(path) ? path : Path.Combine(Root, path));
        var relative = Path.GetRelativePath(Root, full);
        return relative.Replace('\\', '/');
    }
}
