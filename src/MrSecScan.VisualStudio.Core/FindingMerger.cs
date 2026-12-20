namespace MrSecScan.VisualStudio.Core;

/// <summary>
/// Combines a local scan with what the server knows. Local results are the truth for what is in the code now; the
/// server adds the id (so the finding can be triaged) and the triage state, matched by fingerprint.
/// </summary>
public static class FindingMerger
{
    /// <summary>Local findings with server state; ones the server groups as another engine's duplicate are left out.</summary>
    public static IReadOnlyList<Finding> Merge(IEnumerable<Finding> local, IEnumerable<Finding> server) =>
        MergeAll(local, server).Where(f => f.DuplicateOfId is null).ToList();

    internal static IReadOnlyList<Finding> MergeAll(IEnumerable<Finding> local, IEnumerable<Finding> server)
    {
        var byFingerprint = new Dictionary<string, Finding>(StringComparer.Ordinal);
        foreach (var known in server)
        {
            byFingerprint.TryAdd(known.Fingerprint, known);
        }

        return local.Select(finding =>
        {
            if (!byFingerprint.TryGetValue(finding.Fingerprint, out var known))
            {
                return finding;
            }

            return finding with
            {
                Id = known.Id,
                // A finding the server thinks is fixed but that the local scan still sees is open again.
                State = known.State == TriageStates.Fixed ? TriageStates.Reopened : known.State,
                StateReason = known.StateReason,
                AcceptedRiskExpires = known.AcceptedRiskExpires,
                YouTrackIssueId = known.YouTrackIssueId,
                DuplicateOfId = known.DuplicateOfId,
                Kind = string.IsNullOrWhiteSpace(known.Kind) ? finding.Kind : known.Kind,
                VexJustification = known.VexJustification,
                IntroducedCommit = known.IntroducedCommit,
                FixedCommit = known.FixedCommit,
            };
        }).ToList();
    }
}
