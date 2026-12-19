using MrSecScan.Server.Data;

namespace MrSecScan.Server.Ingestion;

/// <summary>
/// Groups SAST findings that different engines report for the same problem: same file, same line and at least one
/// CWE in common (ADR 0014). In each group the primary finding is the most severe, then the oldest, then by engine
/// name; the others point to it with <see cref="Finding.DuplicateOfId"/>. Fixed findings and findings without a
/// CWE are never grouped. Each finding keeps its own fingerprint and lifecycle, so an engine that stops reporting
/// still marks its own finding fixed.
/// </summary>
public static class Deduplicator
{
    /// <summary>Sets <see cref="Finding.DuplicateOfId"/> on every finding in <paramref name="findings"/> (one project).</summary>
    /// <returns>The number of findings marked as duplicates.</returns>
    public static int Assign(IReadOnlyCollection<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);
        foreach (var finding in findings)
        {
            finding.DuplicateOfId = null;
        }

        var candidates = findings.Where(f => f.Kind == "sast" && f.State != FindingStates.Fixed && f.Cwes.Count > 0).ToList();
        var parent = candidates.ToDictionary(f => f.Id, f => f.Id);

        Guid Find(Guid id)
        {
            while (parent[id] != id)
            {
                parent[id] = parent[parent[id]];
                id = parent[id];
            }

            return id;
        }

        foreach (var byPlace in candidates.GroupBy(f => (f.Path, f.Line)))
        {
            var list = byPlace.ToList();
            for (var i = 0; i < list.Count; i++)
            {
                for (var j = i + 1; j < list.Count; j++)
                {
                    if (list[i].Engine != list[j].Engine && list[i].Cwes.Intersect(list[j].Cwes, StringComparer.OrdinalIgnoreCase).Any())
                    {
                        parent[Find(list[i].Id)] = Find(list[j].Id);
                    }
                }
            }
        }

        var duplicates = 0;
        foreach (var group in candidates.GroupBy(f => Find(f.Id)).Where(g => g.Count() > 1))
        {
            var primary = group
                .OrderBy(f => Severities.Rank(f.Severity))
                .ThenBy(f => f.FirstSeen)
                .ThenBy(f => f.Engine, StringComparer.Ordinal)
                .ThenBy(f => f.RuleId, StringComparer.Ordinal)
                .First();
            foreach (var other in group.Where(f => f.Id != primary.Id))
            {
                other.DuplicateOfId = primary.Id;
                duplicates++;
            }
        }

        return duplicates;
    }
}
