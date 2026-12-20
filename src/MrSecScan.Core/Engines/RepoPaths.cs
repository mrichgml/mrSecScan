namespace MrSecScan.Core.Engines;

/// <summary>
/// Path rules shared by scanning on Windows and Linux. Finding paths use forward slashes and are
/// relative to the scan root, so the same repository gets the same fingerprint on either system.
/// Drive-letter and UNC paths are recognised even when this process is running on Linux, which
/// lets a Windows SARIF file be read anywhere.
/// </summary>
public static class RepoPaths
{
    /// <summary>Turns a SARIF URI or a plain path into a filesystem path with forward slashes.</summary>
    public static string FromSarifUri(string uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (uri.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            var normalised = uri.StartsWith("file://", StringComparison.OrdinalIgnoreCase)
                ? uri
                : "file://" + uri["file:".Length..];
            if (Uri.TryCreate(normalised, UriKind.Absolute, out var parsed) && parsed.IsFile)
            {
                return Canonical(parsed.LocalPath);
            }
        }

        return Canonical(Uri.UnescapeDataString(uri));
    }

    /// <summary>
    /// Makes <paramref name="path"/> relative to <paramref name="root"/> and writes it with forward slashes.
    /// A relative path, including one that uses backslashes, is resolved against the root.
    /// </summary>
    public static string Relativise(string root, string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        ArgumentNullException.ThrowIfNull(path);

        var rootPath = Canonical(FromSarifUri(root));
        var full = Canonical(FromSarifUri(path));
        if (!IsAbsolute(full))
        {
            full = Canonical(rootPath.TrimEnd('/') + "/" + full);
        }

        var comparison = IsWindowsStyle(rootPath) || IsWindowsStyle(full)
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        if (full.Equals(rootPath, comparison))
        {
            return ".";
        }

        var prefix = rootPath.EndsWith('/') ? rootPath : rootPath + "/";
        if (full.StartsWith(prefix, comparison))
        {
            return full[prefix.Length..];
        }

        return RelativeFrom(rootPath, full, comparison);
    }

    /// <summary>Forward slashes, no <c>.</c> segments, and no trailing slash except for a root.</summary>
    public static string Canonical(string path)
    {
        var value = path.Replace('\\', '/');
        var unc = value.StartsWith("//", StringComparison.Ordinal);
        var rooted = value.StartsWith('/');
        var drive = value.Length >= 2 && char.IsAsciiLetter(value[0]) && value[1] == ':';

        var parts = new List<string>();
        foreach (var part in value.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".")
            {
                continue;
            }

            if (part == "..")
            {
                if (parts.Count > 0 && parts[^1] != "..")
                {
                    parts.RemoveAt(parts.Count - 1);
                }
                else if (!rooted && !drive && !unc)
                {
                    parts.Add(part);
                }

                continue;
            }

            parts.Add(part);
        }

        var joined = string.Join('/', parts);
        if (drive)
        {
            // Keep the drive letter and treat "C:" as the root of that drive.
            var rest = joined.Length >= 2 ? joined[2..].TrimStart('/') : string.Empty;
            return rest.Length == 0 ? joined[..2] + "/" : joined[..2] + "/" + rest;
        }

        if (unc)
        {
            return "//" + joined;
        }

        if (rooted)
        {
            return "/" + joined;
        }

        return joined.Length == 0 ? "." : joined;
    }

    /// <summary>Percent-encodes a finding path so it is a SARIF URI reference. Slashes stay as separators.</summary>
    public static string ToUriReference(string path)
    {
        var value = Canonical(path);
        return Escape(value);
    }

    /// <summary>True when a relative finding path stays inside the scan root.</summary>
    public static bool IsInsideRoot(string relativePath)
    {
        var path = Canonical(relativePath);
        return path != ".." && !path.StartsWith("../", StringComparison.Ordinal) && !IsAbsolute(path);
    }

    /// <summary>A <c>file:</c> URI for a scan root, with a trailing slash, using forward slashes.</summary>
    public static string ToFileUri(string root)
    {
        var path = Canonical(root);
        if (!path.EndsWith('/'))
        {
            path += "/";
        }

        if (IsWindowsStyle(path) && path.Length >= 2 && path[1] == ':')
        {
            return "file:///" + Escape(path);
        }

        if (path.StartsWith("//", StringComparison.Ordinal))
        {
            return "file:" + Escape(path);
        }

        if (!path.StartsWith('/'))
        {
            path = "/" + path;
        }

        return "file://" + Escape(path);
    }

    private static bool IsAbsolute(string path) =>
        path.StartsWith('/') || (path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '/');

    private static bool IsWindowsStyle(string path) =>
        path.StartsWith("//", StringComparison.Ordinal)
        || (path.Length >= 2 && char.IsAsciiLetter(path[0]) && path[1] == ':');

    private static string RelativeFrom(string root, string full, StringComparison comparison)
    {
        var rootParts = root.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var fullParts = full.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var shared = 0;
        while (shared < rootParts.Length && shared < fullParts.Length
            && rootParts[shared].Equals(fullParts[shared], comparison))
        {
            shared++;
        }

        var up = rootParts.Length - shared;
        var tail = fullParts.Skip(shared);
        return string.Join('/', Enumerable.Repeat("..", up).Concat(tail));
    }

    private static string Escape(string path)
    {
        var segments = path.Split('/');
        for (var i = 0; i < segments.Length; i++)
        {
            if (segments[i].Length == 2 && char.IsAsciiLetter(segments[i][0]) && segments[i][1] == ':')
            {
                continue;
            }

            if (segments[i].Length > 0)
            {
                segments[i] = Uri.EscapeDataString(segments[i]);
            }
        }

        return string.Join('/', segments);
    }
}
