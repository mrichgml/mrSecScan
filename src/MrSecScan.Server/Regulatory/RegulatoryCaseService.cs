using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Regulatory;

public sealed record CaseChangeResult(bool NotFound, Dictionary<string, string[]> Errors, CaseDto? Case);

/// <summary>Reading cases and recording submissions and closures; used by the API and the staff pages.</summary>
public sealed class RegulatoryCaseService(AppDbContext db, TimeProvider clock, IOptionsMonitor<ReportingClockOptions> options)
{
    public async Task<List<CaseSummaryDto>> ListAsync(bool open, CancellationToken ct)
    {
        var query = db.RegulatoryCases.AsNoTracking();
        if (open)
        {
            query = query.Where(c => c.ClosedAt == null);
        }

        var now = clock.GetUtcNow();
        var warn = options.CurrentValue.WarnBefore;
        var cases = await query.OrderByDescending(c => c.AwareAt).Take(500).ToListAsync(ct).ConfigureAwait(false);
        return cases
            .Select(c => new CaseSummaryDto(c.Id, c.Kind, c.Regime, c.Title, c.ProductName, c.AwareAt, c.ClosedAt is null ? ReportingClock.Next(c, now, warn) : null, c.ClosedAt))
            .OrderBy(s => s.ClosedAt is not null)
            .ThenBy(s => s.Next?.DueAt ?? DateTimeOffset.MaxValue)
            .ToList();
    }

    public async Task<CaseDto?> GetAsync(Guid id, CancellationToken ct)
    {
        var c = await db.RegulatoryCases.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct).ConfigureAwait(false);
        if (c is null)
        {
            return null;
        }

        var now = clock.GetUtcNow();
        var warn = options.CurrentValue.WarnBefore;
        var history = await db.RegulatoryCaseEvents.Where(e => e.CaseId == id).OrderBy(e => e.At).ThenBy(e => e.Id)
            .Select(e => new CaseEventDto(e.Action, e.Stage, e.Actor, e.Note, e.At)).ToListAsync(ct).ConfigureAwait(false);
        return new CaseDto(c, ReportingClock.EvaluateAll(c, now, warn), c.ClosedAt is null ? ReportingClock.Next(c, now, warn) : null, history);
    }

    /// <summary>Records that a report was submitted to the authority (or users were informed).</summary>
    public async Task<CaseChangeResult> SubmitAsync(Guid id, SubmissionRequest request, string actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var errors = new Dictionary<string, string[]>();
        var c = await db.RegulatoryCases.FindAsync([id], ct).ConfigureAwait(false);
        if (c is null)
        {
            return new CaseChangeResult(true, errors, null);
        }

        var now = clock.GetUtcNow();
        var at = request.At ?? now;
        if (c.ClosedAt is not null)
        {
            errors["case"] = ["The case is closed."];
        }

        if (request.Stage is null || !ReportStages.All.Contains(request.Stage))
        {
            errors["stage"] = [$"Stage must be one of: {string.Join(", ", ReportStages.All)}."];
        }
        else if (ReportingClock.SubmittedAt(c, request.Stage) is not null)
        {
            errors["stage"] = ["This stage is already recorded."];
        }

        if (at > now + TimeSpan.FromMinutes(5) || at < c.AwareAt)
        {
            errors["at"] = ["The time must be between becoming aware and now."];
        }

        if (request.Reference?.Length > CaseLimits.ShortText || request.Note?.Length > CaseLimits.LongText)
        {
            errors["reference"] = ["Reference or note too long."];
        }

        if (errors.Count > 0)
        {
            return new CaseChangeResult(false, errors, null);
        }

        switch (request.Stage)
        {
            case ReportStages.EarlyWarning: c.EarlyWarningSubmittedAt = at; break;
            case ReportStages.Notification: c.NotificationSubmittedAt = at; break;
            case ReportStages.FinalReport: c.FinalReportSubmittedAt = at; break;
            default: c.UsersInformedAt = at; break;
        }

        c.AuthorityReference ??= Clean(request.Reference);
        c.UpdatedAt = now;
        var due = ReportingClock.DueAt(c, request.Stage!);
        var note = due is { } d && at > d ? $"Late by {(at - d).TotalHours:0.#} hours. {request.Note}".Trim() : Clean(request.Note);
        db.RegulatoryCaseEvents.Add(new RegulatoryCaseEvent { CaseId = c.Id, Action = "submitted", Stage = request.Stage, Actor = actor, Note = note, At = now });
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return new CaseChangeResult(false, errors, await GetAsync(id, ct).ConfigureAwait(false));
    }

    public async Task<CaseChangeResult> CloseAsync(Guid id, string? reason, string actor, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var c = await db.RegulatoryCases.FindAsync([id], ct).ConfigureAwait(false);
        if (c is null)
        {
            return new CaseChangeResult(true, errors, null);
        }

        if (string.IsNullOrWhiteSpace(reason) || reason.Length > CaseLimits.LongText || c.ClosedAt is not null)
        {
            errors["reason"] = ["A reason is required, and the case must be open."];
            return new CaseChangeResult(false, errors, null);
        }

        var now = clock.GetUtcNow();
        c.ClosedAt = now;
        c.CloseReason = reason.Trim();
        c.UpdatedAt = now;
        db.RegulatoryCaseEvents.Add(new RegulatoryCaseEvent { CaseId = c.Id, Action = "closed", Actor = actor, Note = c.CloseReason, At = now });
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return new CaseChangeResult(false, errors, await GetAsync(id, ct).ConfigureAwait(false));
    }

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
