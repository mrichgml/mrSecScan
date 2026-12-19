namespace MrSecScan.Core.Engines;

public static class SourceFiles
{
    private static readonly HashSet<string> IgnoredDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", "bin", "obj", "build", "out", "target", ".gradle", "node_modules", ".idea", ".vs", "third_party", "vendor",
    };

    /// <summary>Enumerates files under <paramref name="root"/> with the given extensions, skipping build and VCS folders.</summary>
    public static IReadOnlyList<string> Find(string root, IReadOnlyCollection<string> extensions)
    {
        var results = new List<string>();
        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.Count > 0)
        {
            var directory = pending.Pop();
            foreach (var sub in Directory.EnumerateDirectories(directory))
            {
                if (!IgnoredDirectories.Contains(Path.GetFileName(sub)))
                {
                    pending.Push(sub);
                }
            }

            results.AddRange(Directory.EnumerateFiles(directory)
                .Where(f => extensions.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase)));
        }

        results.Sort(StringComparer.Ordinal);
        return results;
    }
}
