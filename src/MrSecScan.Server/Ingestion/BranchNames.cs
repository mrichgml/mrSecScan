namespace MrSecScan.Server.Ingestion;

/// <summary>
/// Branch and depot-path names used as a project's default branch.
/// Perforce depot paths are compared after trimming a trailing slash and a trailing <c>/...</c> wildcard,
/// so <c>//depot/Product/MAIN/...</c> matches the default branch <c>//depot/Product/MAIN</c>.
/// Git branch names are only trimmed; case is preserved.
/// </summary>
public static class BranchNames
{
    /// <summary>Longest branch or depot path the server stores.</summary>
    public const int MaxLength = 1024;

    /// <summary>Returns the stored form of a branch or depot path, or null when the value is empty.</summary>
    public static string? Normalize(string? branch)
    {
        if (string.IsNullOrWhiteSpace(branch))
        {
            return null;
        }

        var value = branch.Trim();
        if (value.StartsWith("//", StringComparison.Ordinal))
        {
            value = value.TrimEnd('/');
            if (value.EndsWith("/...", StringComparison.Ordinal))
            {
                value = value[..^4].TrimEnd('/');
            }
        }

        return value.Length == 0 ? null : value;
    }

    /// <summary>True when both names identify the same branch or depot path.</summary>
    public static bool Same(string? left, string? right)
    {
        var a = Normalize(left);
        var b = Normalize(right);
        return a is not null && b is not null && string.Equals(a, b, StringComparison.Ordinal);
    }

    /// <summary>
    /// A TeamCity personal build of a shelved changelist uploads as <c>shelf/&lt;CL&gt;</c>.
    /// Those scans are compared with the project and never change finding state.
    /// </summary>
    public static bool IsShelf(string? branch)
    {
        var value = Normalize(branch);
        return value is not null
            && value.StartsWith("shelf/", StringComparison.Ordinal)
            && value.Length > "shelf/".Length;
    }
}
