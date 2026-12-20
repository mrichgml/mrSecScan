using MrSecScan.Core.Engines;

namespace MrSecScan.Engines.Rust;

/// <summary>A Cargo package or workspace that Clippy should analyse once.</summary>
/// <param name="Directory">Directory that contains <c>Cargo.toml</c>.</param>
/// <param name="ManifestPath">Absolute path of <c>Cargo.toml</c>.</param>
/// <param name="HasLockfile">True when <c>Cargo.lock</c> sits next to the manifest.</param>
internal sealed record RustProject(string Directory, string ManifestPath, bool HasLockfile);

/// <summary>Finds Cargo workspaces and standalone packages, skipping members already covered by a workspace scan.</summary>
internal static class RustProjects
{
    public static IReadOnlyList<RustProject> Discover(string root)
    {
        var manifests = SourceFiles.Find(root, [".toml"])
            .Where(f => Path.GetFileName(f) == "Cargo.toml")
            .ToList();

        var workspaceDirs = new HashSet<string>(StringComparer.Ordinal);
        var coveredMembers = new HashSet<string>(StringComparer.Ordinal);

        foreach (var manifest in manifests)
        {
            var text = File.ReadAllText(manifest);
            if (!IsWorkspace(text))
            {
                continue;
            }

            var dir = Path.GetDirectoryName(manifest)!;
            workspaceDirs.Add(dir);
            foreach (var member in MemberDirectories(dir, text))
            {
                coveredMembers.Add(member);
            }
        }

        var projects = new List<RustProject>();
        foreach (var manifest in manifests)
        {
            var dir = Path.GetDirectoryName(manifest)!;
            if (workspaceDirs.Contains(dir) || !IsCoveredByWorkspace(dir, coveredMembers, workspaceDirs))
            {
                projects.Add(new RustProject(dir, manifest, File.Exists(Path.Combine(dir, "Cargo.lock"))));
            }
        }

        return projects;
    }

    internal static bool IsWorkspace(string cargoToml) =>
        cargoToml.Split('\n').Any(line =>
        {
            var trimmed = line.Trim();
            return trimmed == "[workspace]" || trimmed.StartsWith("[workspace]", StringComparison.Ordinal);
        });

    internal static IReadOnlyList<string> MemberDirectories(string workspaceDir, string cargoToml)
    {
        var members = new List<string>();
        var inMembers = false;
        foreach (var raw in cargoToml.Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("members", StringComparison.Ordinal) && line.Contains('=', StringComparison.Ordinal))
            {
                inMembers = true;
            }

            if (!inMembers)
            {
                continue;
            }

            foreach (var value in QuotedValues(line))
            {
                members.AddRange(ExpandMember(workspaceDir, value));
            }

            if (inMembers && line.Contains(']', StringComparison.Ordinal))
            {
                break;
            }
        }

        return members;
    }

    private static bool IsCoveredByWorkspace(string directory, HashSet<string> members, HashSet<string> workspaces)
    {
        if (members.Contains(directory))
        {
            return true;
        }

        // A package nested under a workspace root that listed it via a glob is covered too.
        return workspaces.Any(ws =>
            !string.Equals(directory, ws, StringComparison.Ordinal)
            && directory.StartsWith(ws + Path.DirectorySeparatorChar, StringComparison.Ordinal)
            && members.Any(m => directory == m || directory.StartsWith(m + Path.DirectorySeparatorChar, StringComparison.Ordinal)));
    }

    private static IEnumerable<string> ExpandMember(string workspaceDir, string member)
    {
        if (member.Contains('*', StringComparison.Ordinal))
        {
            var parent = Path.GetDirectoryName(Path.Combine(workspaceDir, member.Replace('/', Path.DirectorySeparatorChar))) ?? workspaceDir;
            if (!Directory.Exists(parent))
            {
                yield break;
            }

            foreach (var dir in Directory.EnumerateDirectories(parent))
            {
                if (File.Exists(Path.Combine(dir, "Cargo.toml")))
                {
                    yield return Path.GetFullPath(dir);
                }
            }

            yield break;
        }

        yield return Path.GetFullPath(Path.Combine(workspaceDir, member.Replace('/', Path.DirectorySeparatorChar)));
    }

    private static IEnumerable<string> QuotedValues(string line)
    {
        var i = 0;
        while (i < line.Length)
        {
            var start = line.IndexOf('"', i);
            if (start < 0)
            {
                yield break;
            }

            var end = line.IndexOf('"', start + 1);
            if (end < 0)
            {
                yield break;
            }

            yield return line[(start + 1)..end];
            i = end + 1;
        }
    }
}
