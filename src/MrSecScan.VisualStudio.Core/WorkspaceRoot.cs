namespace MrSecScan.VisualStudio.Core;

/// <summary>
/// Finds the repository root used for finding paths and local scans. From the start folder upwards, the first match is:
/// a folder that contains <c>.mrsecscan</c>, then a folder that contains the file named by <c>P4CONFIG</c>,
/// then a folder that contains <c>.git</c>, then the start folder itself.
/// </summary>
public static class WorkspaceRoot
{
    /// <summary>The Perforce variable whose value is a file name, not a path. See the Perforce P4CONFIG page.</summary>
    public const string P4ConfigVariable = "P4CONFIG";

    /// <summary>
    /// Resolves the repository root. <paramref name="p4ConfigFileName"/> is the <c>P4CONFIG</c> value;
    /// null reads the process environment. A value that is not a bare file name is ignored.
    /// </summary>
    public static string Find(string startDirectory, string? p4ConfigFileName = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(startDirectory);
        var start = Path.GetFullPath(startDirectory);
        var p4Name = FileName(p4ConfigFileName ?? Environment.GetEnvironmentVariable(P4ConfigVariable));

        return First(start, dir => Directory.Exists(Path.Combine(dir, ".mrsecscan")))
            ?? (p4Name is null ? null : First(start, dir => File.Exists(Path.Combine(dir, p4Name))))
            ?? First(start, dir => Directory.Exists(Path.Combine(dir, ".git")) || File.Exists(Path.Combine(dir, ".git")))
            ?? start;
    }

    /// <summary>A P4CONFIG value must be a file name. Paths are rejected so the search stays inside each folder.</summary>
    internal static string? FileName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var name = value.Trim();
        if (name is "." or ".." || name.IndexOfAny(['/', '\\']) >= 0 || Path.IsPathRooted(name))
        {
            return null;
        }

        return name;
    }

    private static string? First(string start, Func<string, bool> match)
    {
        for (var dir = new DirectoryInfo(start); dir is not null; dir = dir.Parent)
        {
            if (match(dir.FullName))
            {
                return dir.FullName;
            }
        }

        return null;
    }
}
