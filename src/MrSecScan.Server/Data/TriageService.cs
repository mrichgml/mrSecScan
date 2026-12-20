using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Api;

namespace MrSecScan.Server.Data;

/// <summary>Outcome of a triage attempt. A missing finding, a validation failure and a fixed finding are distinct.</summary>
public sealed record TriageResult(bool NotFound, bool Conflict, Dictionary<string, string[]> Errors, Finding? Finding);

/// <summary>
/// Manual triage for the API and the staff pages. The rules, the audit events and the copy onto duplicate
/// findings are the same whichever caller applies the change.
/// </summary>
public sealed class TriageService(AppDbContext db, TimeProvider clock)
{
    public static Dictionary<string, string[]> Validate(TriageRequest request, DateOnly today)
    {
        ArgumentNullException.ThrowIfNull(request);
        var errors = new Dictionary<string, string[]>();
        if (!FindingStates.Manual.Contains(request.State))
        {
            errors["state"] = [$"State must be one of: {string.Join(", ", FindingStates.Manual)}. 'fixed' and 'reopened' are set by scans."];
            return errors;
        }

        if (FindingStates.NeedReason.Contains(request.State) && string.IsNullOrWhiteSpace(request.Reason))
        {
            errors["reason"] = [$"A reason is required for '{request.State}'."];
        }

        if (request.State == FindingStates.AcceptedRisk && (request.Expires is null || request.Expires <= today))
        {
            errors["expires"] = ["Accepted risk needs a future expiry date."];
        }

        if (request.Justification is not null)
        {
            if (!VexJustifications.All.Contains(request.Justification))
            {
                errors["justification"] = [$"Justification must be one of: {string.Join(", ", VexJustifications.All)}."];
            }
            else if (request.State is not (FindingStates.FalsePositive or FindingStates.AcceptedRisk or FindingStates.WontFix))
            {
                errors["justification"] = ["A VEX justification says why the product is not affected; use it with false_positive, wont_fix or accepted_risk."];
            }
        }

        return errors;
    }

    /// <summary>Applies a person's triage decision and records it, including on open duplicates of the finding.</summary>
    public async Task<TriageResult> ApplyAsync(Guid id, TriageRequest request, string actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var finding = await db.Findings.FindAsync([id], ct).ConfigureAwait(false);
        if (finding is null)
        {
            return new TriageResult(true, false, [], null);
        }

        var errors = Validate(request, DateOnly.FromDateTime(clock.GetUtcNow().UtcDateTime));
        if (errors.Count > 0)
        {
            return new TriageResult(false, false, errors, finding);
        }

        if (finding.State == FindingStates.Fixed)
        {
            return new TriageResult(false, true, [], finding);
        }

        var now = clock.GetUtcNow();
        db.TriageEvents.Add(new TriageEvent { FindingId = finding.Id, FromState = finding.State, ToState = request.State, Actor = actor, Reason = request.Reason, At = now });
        finding.State = request.State;
        finding.StateReason = request.Reason;
        finding.AcceptedRiskExpires = request.State == FindingStates.AcceptedRisk ? request.Expires : null;
        finding.VexJustification = request.Justification;

        // A decision on the primary finding of a duplicate group applies to the other engines' reports too.
        var duplicates = await db.Findings.Where(f => f.DuplicateOfId == finding.Id && f.State != FindingStates.Fixed).ToListAsync(ct).ConfigureAwait(false);
        foreach (var duplicate in duplicates.Where(d => d.State != request.State || d.StateReason != request.Reason))
        {
            db.TriageEvents.Add(new TriageEvent
            {
                FindingId = duplicate.Id, FromState = duplicate.State, ToState = request.State, Actor = actor,
                Reason = $"Same problem as finding {finding.Id} ({finding.Engine} {finding.RuleId}): {request.Reason}".TrimEnd(' ', ':'),
                At = now,
            });
            duplicate.State = request.State;
            duplicate.StateReason = request.Reason;
            duplicate.AcceptedRiskExpires = finding.AcceptedRiskExpires;
            duplicate.VexJustification = request.Justification;
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return new TriageResult(false, false, [], finding);
    }
}
