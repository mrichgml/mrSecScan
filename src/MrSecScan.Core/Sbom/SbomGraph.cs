using MrSecScan.Core.Model;

namespace MrSecScan.Core.Sbom;

/// <summary>Maps graph package URLs onto SBOM component references.</summary>
internal static class SbomGraph
{
    public static string? Match(string purl, IReadOnlyList<Component> components)
    {
        foreach (var component in components)
        {
            if (SamePurl(component.Purl, purl))
            {
                return component.Purl;
            }
        }

        return null;
    }

    public static bool SamePurl(string left, string right) =>
        string.Equals(Decode(left), Decode(right), StringComparison.OrdinalIgnoreCase);

    public static IReadOnlyDictionary<string, List<string>> DependsOn(
        DependencyGraph graph,
        IReadOnlyList<Component> components)
    {
        var map = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        void Add(string from, string to)
        {
            if (!map.TryGetValue(from, out var list))
            {
                list = [];
                map[from] = list;
            }

            if (!list.Contains(to, StringComparer.Ordinal))
            {
                list.Add(to);
            }
        }

        foreach (var component in components)
        {
            map.TryAdd(component.Purl, []);
        }

        map.TryAdd(DependencyGraph.RootRef, []);
        foreach (var edge in graph.Edges)
        {
            var to = Match(edge.ToPurl, components);
            if (to is null)
            {
                continue;
            }

            if (edge.FromPurl is null)
            {
                Add(DependencyGraph.RootRef, to);
                continue;
            }

            var from = Match(edge.FromPurl, components);
            if (from is not null)
            {
                Add(from, to);
            }
        }

        foreach (var list in map.Values)
        {
            list.Sort(StringComparer.Ordinal);
        }

        return map;
    }

    private static string Decode(string purl)
    {
        try
        {
            return Uri.UnescapeDataString(purl);
        }
        catch (UriFormatException)
        {
            return purl;
        }
    }
}
