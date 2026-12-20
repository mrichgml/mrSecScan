using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Data;
using MrSecScan.Server.Kev;
using MrSecScan.Server.Sbom;

namespace MrSecScan.Server.Ingestion;

public sealed record IngestionSummary(
    Guid ScanId,
    Guid ProjectId,
    int Total,
    int New,
    int Fixed,
    int Reopened,
    IReadOnlyDictionary<string, int> OpenBySeverity,
    IReadOnlyDictionary<string, int> NewBySeverity,
    IReadOnlyList<string>? NewFingerprints = null);

/// <summary>
/// Applies an uploaded scan to the project's findings:
/// new fingerprints create findings; known ones are refreshed; on the default branch, findings that
/// come back after being fixed are reopened, and open findings from engines that ran but are no
/// longer reported are marked fixed. Every state change is written to the triage history. Afterwards findings that
/// several engines report for the same problem are grouped (<see cref="Deduplicator"/>).
/// </summary>
public sealed class ScanIngestionService(AppDbContext db, TimeProvider clock, ComponentInventoryService inventory)
{
    public async Task<IngestionSummary> IngestAsync(Project project, string branch, string? commit, UploadedScan uploaded, string sarif, string? sbom, string actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(project);
        ArgumentNullException.ThrowIfNull(uploaded);
        var now = clock.GetUtcNow();
        branch = BranchNames.Normalize(branch) ?? branch;
        // A shelf scan is a preview of unsubmitted work. It must not close, reopen or refresh findings,
        // even if the project's default branch was set to the same shelf name.
        var shelf = BranchNames.IsShelf(branch);
        var isDefaultBranch = !shelf && BranchNames.Same(branch, project.DefaultBranch);
        var newBySeverity = new Dictionary<string, int>(StringComparer.Ordinal);
        var newFingerprints = new List<string>();

        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        var scan = new Scan
        {
            ProjectId = project.Id,
            Branch = branch,
            Commit = commit,
            UploadedAt = now,
            UploadedBy = actor,
            Engines = [.. uploaded.Engines],
            Sarif = sarif,
            Sbom = sbom,
            TotalFindings = uploaded.Findings.Count,
        };
        db.Scans.Add(scan);

        var existing = await db.Findings.Where(f => f.ProjectId == project.Id)
            .ToDictionaryAsync(f => f.Fingerprint, StringComparer.Ordinal, cancellationToken).ConfigureAwait(false);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var kevIds = await db.KevEntries.AsNoTracking().Select(e => e.CveId).ToListAsync(cancellationToken).ConfigureAwait(false);
        var kev = new HashSet<string>(kevIds, StringComparer.OrdinalIgnoreCase);

        if (shelf)
        {
            foreach (var item in uploaded.Findings)
            {
                if (!seen.Add(item.Fingerprint))
                {
                    continue;
                }

                // New to this build: the project has never stored the fingerprint, or a scan already marked it fixed.
                if (!existing.TryGetValue(item.Fingerprint, out var known) || known.State == FindingStates.Fixed)
                {
                    scan.NewFindings++;
                    newBySeverity[item.Severity] = newBySeverity.GetValueOrDefault(item.Severity) + 1;
                    newFingerprints.Add(item.Fingerprint);
                }
            }

            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            var shelfOpen = await OpenBySeverityAsync(project.Id, cancellationToken).ConfigureAwait(false);
            return new IngestionSummary(scan.Id, project.Id, scan.TotalFindings, scan.NewFindings, 0, 0, shelfOpen, newBySeverity, newFingerprints);
        }

        foreach (var item in uploaded.Findings)
        {
            if (!seen.Add(item.Fingerprint))
            {
                continue;
            }

            var exploited = item.KnownExploited || KevRefreshService.Matches(item.RuleId, item.Aliases ?? [], kev);
            var severity = KevRefreshService.RaiseIfNeeded(item.Severity, item.KnownExploited, exploited);

            if (!existing.TryGetValue(item.Fingerprint, out var finding))
            {
                finding = new Finding
                {
                    ProjectId = project.Id,
                    Fingerprint = item.Fingerprint,
                    Kind = item.Kind,
                    Engine = item.Engine,
                    RuleId = item.RuleId,
                    Title = item.Title,
                    Severity = severity,
                    KnownExploited = exploited,
                    Path = item.Path,
                    Line = item.Line,
                    Cwes = [.. item.Cwes],
                    Purl = item.Purl,
                    Aliases = [.. item.Aliases ?? []],
                    FixedVersions = [.. item.FixedVersions ?? []],
                    FirstSeen = now,
                    LastSeen = now,
                    LastScanId = scan.Id,
                    IntroducedCommit = commit,
                };
                db.Findings.Add(finding);
                existing[finding.Fingerprint] = finding;
                AddEvent(finding, null, FindingStates.New, $"First found in scan {scan.Id} ({branch}).");
                scan.NewFindings++;
                newBySeverity[severity] = newBySeverity.GetValueOrDefault(severity) + 1;
                newFingerprints.Add(item.Fingerprint);
            }
            else
            {
                finding.Title = item.Title;
                if (finding.KnownExploited && !exploited)
                {
                    // A CVE stays flagged after it has been listed; a later scan without --kev must not drop the raised severity.
                    exploited = true;
                    severity = KevRefreshService.RaiseIfNeeded(item.Severity, alreadyFlagged: item.KnownExploited, exploited: true);
                }

                finding.Severity = severity;
                finding.KnownExploited = exploited;
                finding.Path = item.Path;
                finding.Line = item.Line;
                finding.Cwes = [.. item.Cwes];
                finding.Aliases = [.. item.Aliases ?? []];
                finding.FixedVersions = [.. item.FixedVersions ?? []];
                finding.LastSeen = now;
                finding.LastScanId = scan.Id;
                if (isDefaultBranch && finding.State == FindingStates.Fixed)
                {
                    AddEvent(finding, finding.State, FindingStates.Reopened, $"Reported again in scan {scan.Id}.");
                    finding.State = FindingStates.Reopened;
                    finding.StateReason = null;
                    finding.VexJustification = null;
                    finding.FixedCommit = null;
                    scan.ReopenedFindings++;
                }
            }

            db.Occurrences.Add(new FindingOccurrence { FindingId = finding.Id, ScanId = scan.Id, Path = item.Path, Line = item.Line });
        }

        if (isDefaultBranch)
        {
            var enginesRun = uploaded.Engines.ToHashSet(StringComparer.Ordinal);
            foreach (var finding in existing.Values.Where(f => f.State != FindingStates.Fixed && enginesRun.Contains(f.Engine) && !seen.Contains(f.Fingerprint)))
            {
                AddEvent(finding, finding.State, FindingStates.Fixed, $"Not reported by {finding.Engine} in scan {scan.Id}.");
                finding.State = FindingStates.Fixed;
                finding.StateReason = null;
                finding.VexJustification = null;
                finding.FixedCommit = commit;
                scan.FixedFindings++;
            }
        }

        Deduplicator.Assign(existing.Values);

        // A new report of a problem that someone already triaged (through another engine's finding) takes that decision.
        var byId = existing.Values.ToDictionary(f => f.Id);
        foreach (var duplicate in existing.Values.Where(f => f.DuplicateOfId is not null && f.State == FindingStates.New))
        {
            var primary = byId[duplicate.DuplicateOfId!.Value];
            if (FindingStates.Manual.Contains(primary.State) && primary.State != FindingStates.New)
            {
                AddEvent(duplicate, duplicate.State, primary.State, $"Same problem as finding {primary.Id} ({primary.Engine} {primary.RuleId}), which is {primary.State}.");
                duplicate.State = primary.State;
                duplicate.StateReason = primary.StateReason;
                duplicate.AcceptedRiskExpires = primary.AcceptedRiskExpires;
                duplicate.VexJustification = primary.VexJustification;
            }
        }
        // The inventory is the latest default-branch SBOM. A branch scan, or a default-branch scan with no SBOM, leaves it alone.
        if (isDefaultBranch && sbom is not null)
        {
            await inventory.ReplaceAsync(project.Id, scan.Id, sbom, cancellationToken).ConfigureAwait(false);
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);

        var open = await OpenBySeverityAsync(project.Id, cancellationToken).ConfigureAwait(false);

        return new IngestionSummary(scan.Id, project.Id, scan.TotalFindings, scan.NewFindings, scan.FixedFindings, scan.ReopenedFindings, open, newBySeverity, newFingerprints);

        void AddEvent(Finding finding, string? from, string to, string reason) =>
            db.TriageEvents.Add(new TriageEvent { FindingId = finding.Id, FromState = from, ToState = to, Actor = FindingStates.SystemActor, Reason = reason, At = now });
    }

    private Task<Dictionary<string, int>> OpenBySeverityAsync(Guid projectId, CancellationToken cancellationToken) =>
        db.Findings.Where(f => f.ProjectId == projectId && FindingStates.Open.Contains(f.State) && f.DuplicateOfId == null)
            .GroupBy(f => f.Severity).Select(g => new { g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.Key, x => x.Count, cancellationToken);
}
