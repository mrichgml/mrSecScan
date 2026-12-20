using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;
using MrSecScan.Server.Notifications;

namespace MrSecScan.Server.Regulatory;

public sealed record CaseChangeResult(bool NotFound, Dictionary<string, string[]> Errors, CaseDto? Case);

public sealed record CaseCreateResult(Dictionary<string, string[]> Errors, CaseDto? Case);

/// <summary>Reading cases, opening them, and recording submissions and closures; used by the API and the staff pages.</summary>
public sealed partial class RegulatoryCaseService(
    AppDbContext db,
    TimeProvider clock,
    IOptionsMonitor<ReportingClockOptions> options,
    NotificationDispatcher notifier,
    ILogger<RegulatoryCaseService> logger)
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
            .Select(c => new CaseSummaryDto(c.Id, c.Kind, c.Regime, c.Title, c.ProductName, c.AwareAt, c.ClosedAt is null ? ReportingClock.Next(c, now, warn) : null, c.ClosedAt, c.ProjectId))
            .OrderBy(s => s.ClosedAt is not null)
            .ThenBy(s => s.Next?.DueAt ?? DateTimeOffset.MaxValue)
            .ToList();
    }

    /// <summary>Cases opened from a portal report, newest first.</summary>
    public async Task<List<CaseSummaryDto>> ListForReportAsync(Guid reportId, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var warn = options.CurrentValue.WarnBefore;
        var cases = await db.RegulatoryCases.AsNoTracking().Where(c => c.VulnerabilityReportId == reportId)
            .OrderByDescending(c => c.OpenedAt).ToListAsync(ct).ConfigureAwait(false);
        return cases
            .Select(c => new CaseSummaryDto(c.Id, c.Kind, c.Regime, c.Title, c.ProductName, c.AwareAt, c.ClosedAt is null ? ReportingClock.Next(c, now, warn) : null, c.ClosedAt, c.ProjectId))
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

    /// <summary>
    /// Opens a case. When <see cref="CreateCaseRequest.VulnerabilityReportId"/> is set, title, product, versions,
    /// description and project are copied from the report unless the request already gives them.
    /// </summary>
    public async Task<CaseCreateResult> CreateAsync(CreateCaseRequest request, string actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var now = clock.GetUtcNow();
        var errors = new Dictionary<string, string[]>();
        var regime = request.Regime ?? Regimes.Cra;
        if (request.Kind is null || !CaseKinds.All.Contains(request.Kind))
        {
            errors["kind"] = [$"Kind must be one of: {string.Join(", ", CaseKinds.All)}."];
        }

        if (!Regimes.All.Contains(regime))
        {
            errors["regime"] = [$"Regime must be one of: {string.Join(", ", Regimes.All)}."];
        }
        else if (regime == Regimes.Nis2 && request.Kind == CaseKinds.ActivelyExploitedVulnerability)
        {
            errors["regime"] = ["NIS2 Article 23 covers significant incidents; use kind severe_incident."];
        }

        var fields = (CaseFields)request;
        if (request.VulnerabilityReportId is { } reportId)
        {
            var report = await db.VulnerabilityReports.AsNoTracking().FirstOrDefaultAsync(r => r.Id == reportId, ct).ConfigureAwait(false);
            if (report is null)
            {
                errors["vulnerabilityReportId"] = ["Unknown report."];
            }
            else
            {
                fields = fields with
                {
                    Title = request.Title ?? report.Title,
                    ProductName = request.ProductName ?? report.AffectedProduct,
                    ProductVersions = request.ProductVersions ?? report.AffectedVersions,
                    Details = request.Details ?? Truncate(report.Description, CaseLimits.LongText),
                    ProjectId = request.ProjectId ?? report.ProjectId,
                };
            }
        }

        if (string.IsNullOrWhiteSpace(fields.Title))
        {
            errors["title"] = ["Title is required."];
        }

        if (string.IsNullOrWhiteSpace(fields.ProductName))
        {
            errors["productName"] = ["Product name is required."];
        }

        var c = new RegulatoryCase
        {
            Kind = request.Kind ?? string.Empty,
            Regime = regime,
            Title = string.Empty,
            ProductName = string.Empty,
            AwareAt = now,
            OpenedAt = now,
            UpdatedAt = now,
            VulnerabilityReportId = request.VulnerabilityReportId,
        };
        await ApplyFieldsAsync(c, fields, now, errors, ct).ConfigureAwait(false);
        if (errors.Count > 0)
        {
            return new CaseCreateResult(errors, null);
        }

        db.RegulatoryCases.Add(c);
        db.RegulatoryCaseEvents.Add(new RegulatoryCaseEvent { CaseId = c.Id, Action = "opened", Actor = actor, At = now });
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        var early = ReportingClock.DueAt(c, ReportStages.EarlyWarning)!.Value;
        var text = $"[mrSecScan] {ReportingClockService.Describe(c)}: case opened. Early warning due {early:yyyy-MM-dd HH:mm} UTC, notification due {ReportingClock.DueAt(c, ReportStages.Notification):yyyy-MM-dd HH:mm} UTC.";
        try
        {
            await notifier.SendAsync(ReportingClockService.Event(c, "regulatory_case.opened", text, ReportStages.EarlyWarning), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or TaskCanceledException)
        {
            LogWebhookFailed(logger, ex, c.Id);
        }

        return new CaseCreateResult(errors, await GetAsync(c.Id, ct).ConfigureAwait(false));
    }

    /// <summary>Copies non-null fields onto the case, validating them. Returns the names of changed fields.</summary>
    public async Task<List<string>> ApplyFieldsAsync(RegulatoryCase c, CaseFields f, DateTimeOffset now, Dictionary<string, string[]> errors, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(c);
        ArgumentNullException.ThrowIfNull(f);
        ArgumentNullException.ThrowIfNull(errors);
        var changed = new List<string>();

        void Text(string name, string? value, int max, Func<string?> get, Action<string?> set)
        {
            if (value is null)
            {
                return;
            }

            if (value.Length > max)
            {
                errors[name] = [$"{name} is limited to {max} characters."];
                return;
            }

            var clean = Clean(value);
            if (clean != get())
            {
                set(clean);
                changed.Add(name);
            }
        }

        Text("title", f.Title, CaseLimits.Title, () => c.Title, v => c.Title = v ?? c.Title);
        Text("productName", f.ProductName, CaseLimits.ShortText, () => c.ProductName, v => c.ProductName = v ?? c.ProductName);
        Text("productVersions", f.ProductVersions, CaseLimits.ShortText, () => c.ProductVersions, v => c.ProductVersions = v);
        Text("cveId", f.CveId, 40, () => c.CveId, v => c.CveId = v);
        Text("euvdId", f.EuvdId, 40, () => c.EuvdId, v => c.EuvdId = v);
        Text("details", f.Details, CaseLimits.LongText, () => c.Details, v => c.Details = v);
        Text("severityAndImpact", f.SeverityAndImpact, CaseLimits.LongText, () => c.SeverityAndImpact, v => c.SeverityAndImpact = v);
        Text("maliciousActor", f.MaliciousActor, CaseLimits.LongText, () => c.MaliciousActor, v => c.MaliciousActor = v);
        Text("natureOfExploit", f.NatureOfExploit, CaseLimits.LongText, () => c.NatureOfExploit, v => c.NatureOfExploit = v);
        Text("rootCause", f.RootCause, CaseLimits.LongText, () => c.RootCause, v => c.RootCause = v);
        Text("mitigations", f.Mitigations, CaseLimits.LongText, () => c.Mitigations, v => c.Mitigations = v);
        Text("correctiveMeasure", f.CorrectiveMeasure, CaseLimits.LongText, () => c.CorrectiveMeasure, v => c.CorrectiveMeasure = v);
        Text("memberStates", f.MemberStates, CaseLimits.ShortText, () => c.MemberStates, v => c.MemberStates = v);
        Text("authorityReference", f.AuthorityReference, CaseLimits.ShortText, () => c.AuthorityReference, v => c.AuthorityReference = v);

        if (f.CveId is not null && Clean(f.CveId) is { } cve && !System.Text.RegularExpressions.Regex.IsMatch(cve, @"^CVE-\d{4}-\d{4,}$"))
        {
            errors["cveId"] = ["CVE ids look like CVE-2026-12345."];
        }

        if (f.AwareAt is { } aware && aware != c.AwareAt)
        {
            if (aware > now + TimeSpan.FromMinutes(5))
            {
                errors["awareAt"] = ["The became-aware time cannot be in the future."];
            }
            else
            {
                c.AwareAt = aware;
                changed.Add("awareAt");
            }
        }

        if (f.CorrectiveMeasureAvailableAt is { } fixedAt && fixedAt != c.CorrectiveMeasureAvailableAt)
        {
            if (fixedAt > now + TimeSpan.FromMinutes(5))
            {
                errors["correctiveMeasureAvailableAt"] = ["Record the time once the measure is actually available."];
            }
            else
            {
                c.CorrectiveMeasureAvailableAt = fixedAt;
                changed.Add("correctiveMeasureAvailableAt");
            }
        }

        if (f.ProjectId is { } projectId && projectId != c.ProjectId)
        {
            if (await db.Projects.FindAsync([projectId], ct).ConfigureAwait(false) is null)
            {
                errors["projectId"] = ["Unknown project."];
            }
            else
            {
                c.ProjectId = projectId;
                changed.Add("projectId");
            }
        }

        return changed;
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

    [LoggerMessage(Level = LogLevel.Warning, Message = "Webhook for new regulatory case {CaseId} failed")]
    private static partial void LogWebhookFailed(ILogger logger, Exception ex, Guid caseId);

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max];
}
