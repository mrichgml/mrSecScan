namespace MrSecScan.VisualStudio.Core;

/// <summary>Turns a finding's repository-relative path into a file on disk, never outside the repository root.</summary>
public static class FileLocator
{
    /// <returns>The full path, or null if the path is empty or would leave <paramref name="repositoryRoot"/>.</returns>
    public static string? Resolve(string repositoryRoot, string findingPath)
    {
        ArgumentNullException.ThrowIfNull(repositoryRoot);
        if (string.IsNullOrWhiteSpace(findingPath) || Path.IsPathRooted(findingPath) || findingPath.Contains(':', StringComparison.Ordinal))
        {
            return null;
        }

        var root = Path.GetFullPath(repositoryRoot);
        var full = Path.GetFullPath(Path.Combine(root, findingPath.Replace('/', Path.DirectorySeparatorChar)));
        var relative = Path.GetRelativePath(root, full);
        if (relative == "." || relative.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(relative))
        {
            return null;
        }

        return full;
    }
}
