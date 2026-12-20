namespace MrSecScan.Core.Sbom;

/// <summary>One parent-to-child package edge. <see cref="FromPurl"/> is null when the parent is the scanned product.</summary>
public sealed record DependencyEdge(string? FromPurl, string ToPurl);

/// <summary>
/// Dependency relationships read from lock files and resolved build-tool trees.
/// Package URLs are matched to the SBOM inventory case-insensitively.
/// </summary>
public sealed class DependencyGraph
{
    public const string RootRef = "root-component";

    public static DependencyGraph Empty { get; } = new(false, [], [], []);

    public DependencyGraph(
        bool isPresent,
        IReadOnlyList<string> sources,
        IReadOnlyList<DependencyEdge> edges,
        IReadOnlyList<string> warnings)
    {
        IsPresent = isPresent;
        Sources = sources;
        Edges = edges;
        Warnings = warnings;
    }

    /// <summary>True when at least one lock file or dependency tree was read.</summary>
    public bool IsPresent { get; }

    /// <summary>Lock files and build files that contributed edges, relative to the scan root.</summary>
    public IReadOnlyList<string> Sources { get; }

    public IReadOnlyList<DependencyEdge> Edges { get; }

    public IReadOnlyList<string> Warnings { get; }
}
