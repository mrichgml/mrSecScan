using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;
using MrSecScan.Server.Notifications;

namespace MrSecScan.Server.Regulatory;

/// <summary>Text fields of a case. On update, null keeps the current value.</summary>
public record CaseFields
{
    public string? Title { get; init; }
    public string? ProductName { get; init; }
    public string? ProductVersions { get; init; }
    public DateTimeOffset? AwareAt { get; init; }
    public Guid? ProjectId { get; init; }
    public string? CveId { get; init; }
    public string? EuvdId { get; init; }
    public string? Details { get; init; }
    public string? SeverityAndImpact { get; init; }
    public string? MaliciousActor { get; init; }
    public string? NatureOfExploit { get; init; }
    public string? RootCause { get; init; }
    public string? Mitigations { get; init; }
    public string? CorrectiveMeasure { get; init; }
    public DateTimeOffset? CorrectiveMeasureAvailableAt { get; init; }
    public string? MemberStates { get; init; }
    public string? AuthorityReference { get; init; }
}

/// <param name="Kind">actively_exploited_vulnerability or severe_incident.</param>
/// <param name="Regime">cra (default) or nis2.</param>
/// <param name="VulnerabilityReportId">Portal report to start from: title, product, versions and description are copied when not given.</param>
public sealed record CreateCaseRequest : CaseFields
{
    public string? Kind { get; init; }
    public string? Regime { get; init; }
    public Guid? VulnerabilityReportId { get; init; }
}

/// <param name="Stage">early_warning, notification, final_report or users_informed.</param>
/// <param name="At">When it was submitted; defaults to now.</param>
/// <param name="Reference">Reference the authority's platform gave the report.</param>
public sealed record SubmissionRequest(string? Stage, DateTimeOffset? At, string? Reference, string? Note);

public sealed record CloseCaseRequest(string? Reason);

public sealed record CaseSummaryDto(Guid Id, string Kind, string Regime, string Title, string ProductName, DateTimeOffset AwareAt,
    StageDeadline? Next, DateTimeOffset? ClosedAt);

public sealed record CaseEventDto(string Action, string? Stage, string Actor, string? Note, DateTimeOffset At);

public sealed record CaseDto(RegulatoryCase Case, IReadOnlyList<StageDeadline> Stages, StageDeadline? Next, IReadOnlyList<CaseEventDto> History);

public static partial class RegulatoryEndpoints
{
    public static void MapRegulatory(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api/regulatory-cases").RequireAuthorization();

        api.MapGet("/", async (bool? open, AppDbContext db, TimeProvider clock, IOptionsMonitor<ReportingClockOptions> options, CancellationToken ct) =>
        {
            var query = db.RegulatoryCases.AsNoTracking();
            if (open ?? true)
            {
                query = query.Where(c => c.ClosedAt == null);
            }

            var now = clock.GetUtcNow();
            var warn = options.CurrentValue.WarnBefore;
            var cases = await query.OrderByDescending(c => c.AwareAt).Take(500).ToListAsync(ct).ConfigureAwait(false);
            return cases
                .Select(c => new CaseSummaryDto(c.Id, c.Kind, c.Regime, c.Title, c.ProductName, c.AwareAt, ReportingClock.Next(c, now, warn), c.ClosedAt))
                .OrderBy(s => s.ClosedAt is not null)
                .ThenBy(s => s.Next?.DueAt ?? DateTimeOffset.MaxValue)
                .ToList();
        });

        api.MapPost("/", async (CreateCaseRequest request, AppDbContext db, ClaimsPrincipal user, TimeProvider clock, WebhookNotifier notifier,
            IOptionsMonitor<ReportingClockOptions> options, ILoggerFactory loggers, CancellationToken ct) =>
        {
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
            await ApplyAsync(c, fields, db, now, errors, ct).ConfigureAwait(false);
            if (errors.Count > 0)
            {
                return Results.ValidationProblem(errors);
            }

            db.RegulatoryCases.Add(c);
            db.RegulatoryCaseEvents.Add(new RegulatoryCaseEvent { CaseId = c.Id, Action = "opened", Actor = Actor(user), At = now });
            await db.SaveChangesAsync(ct).ConfigureAwait(false);

            var early = ReportingClock.DueAt(c, ReportStages.EarlyWarning)!.Value;
            var text = $"[mrSecScan] {ReportingClockService.Describe(c)}: case opened. Early warning due {early:yyyy-MM-dd HH:mm} UTC, notification due {ReportingClock.DueAt(c, ReportStages.Notification):yyyy-MM-dd HH:mm} UTC.";
            try
            {
                await notifier.SendAsync(ReportingClockService.Event(c, "regulatory_case.opened", text, ReportStages.EarlyWarning), ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or TaskCanceledException)
            {
                LogWebhookFailed(loggers.CreateLogger("MrSecScan.Regulatory"), ex, c.Id);
            }

            return Results.Created($"/api/regulatory-cases/{c.Id}", await LoadAsync(db, c.Id, now, options.CurrentValue.WarnBefore, ct).ConfigureAwait(false));
        });

        api.MapGet("/{id:guid}", async (Guid id, AppDbContext db, TimeProvider clock, IOptionsMonitor<ReportingClockOptions> options, CancellationToken ct) =>
            await LoadAsync(db, id, clock.GetUtcNow(), options.CurrentValue.WarnBefore, ct).ConfigureAwait(false) is { } dto ? Results.Ok(dto) : Results.NotFound());

        api.MapPatch("/{id:guid}", async (Guid id, CaseFields request, AppDbContext db, ClaimsPrincipal user, TimeProvider clock,
            IOptionsMonitor<ReportingClockOptions> options, CancellationToken ct) =>
        {
            var c = await db.RegulatoryCases.FindAsync([id], ct).ConfigureAwait(false);
            if (c is null)
            {
                return Results.NotFound();
            }

            var now = clock.GetUtcNow();
            var errors = new Dictionary<string, string[]>();
            if (c.ClosedAt is not null)
            {
                errors["case"] = ["The case is closed."];
            }

            var oldAware = c.AwareAt;
            var changed = await ApplyAsync(c, request, db, now, errors, ct).ConfigureAwait(false);
            if (errors.Count > 0)
            {
                return Results.ValidationProblem(errors);
            }

            if (changed.Count > 0)
            {
                var note = "Changed: " + string.Join(", ", changed);
                if (c.AwareAt != oldAware)
                {
                    note += $". Became-aware time moved from {oldAware:yyyy-MM-dd HH:mm} to {c.AwareAt:yyyy-MM-dd HH:mm} UTC";
                }

                c.SentAlerts = [];
                c.UpdatedAt = now;
                db.RegulatoryCaseEvents.Add(new RegulatoryCaseEvent { CaseId = c.Id, Action = "updated", Actor = Actor(user), Note = note, At = now });
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
            }

            return Results.Ok(await LoadAsync(db, id, now, options.CurrentValue.WarnBefore, ct).ConfigureAwait(false));
        });

        api.MapPost("/{id:guid}/submissions", async (Guid id, SubmissionRequest request, AppDbContext db, ClaimsPrincipal user, TimeProvider clock,
            IOptionsMonitor<ReportingClockOptions> options, CancellationToken ct) =>
        {
            var c = await db.RegulatoryCases.FindAsync([id], ct).ConfigureAwait(false);
            if (c is null)
            {
                return Results.NotFound();
            }

            var now = clock.GetUtcNow();
            var at = request.At ?? now;
            var errors = new Dictionary<string, string[]>();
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
                return Results.ValidationProblem(errors);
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
            db.RegulatoryCaseEvents.Add(new RegulatoryCaseEvent { CaseId = c.Id, Action = "submitted", Stage = request.Stage, Actor = Actor(user), Note = note, At = now });
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return Results.Ok(await LoadAsync(db, id, now, options.CurrentValue.WarnBefore, ct).ConfigureAwait(false));
        });

        api.MapGet("/{id:guid}/draft", async (Guid id, string? stage, AppDbContext db, CancellationToken ct) =>
        {
            var c = await db.RegulatoryCases.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct).ConfigureAwait(false);
            if (c is null)
            {
                return Results.NotFound();
            }

            return stage is not null && ReportStages.All.Contains(stage)
                ? Results.Text(RegulatoryDrafts.Build(c, stage), "text/plain; charset=utf-8")
                : Results.ValidationProblem(new Dictionary<string, string[]> { ["stage"] = [$"Stage must be one of: {string.Join(", ", ReportStages.All)}."] });
        });

        api.MapPost("/{id:guid}/close", async (Guid id, CloseCaseRequest request, AppDbContext db, ClaimsPrincipal user, TimeProvider clock,
            IOptionsMonitor<ReportingClockOptions> options, CancellationToken ct) =>
        {
            var c = await db.RegulatoryCases.FindAsync([id], ct).ConfigureAwait(false);
            if (c is null)
            {
                return Results.NotFound();
            }

            if (string.IsNullOrWhiteSpace(request.Reason) || request.Reason.Length > CaseLimits.LongText || c.ClosedAt is not null)
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["reason"] = ["A reason is required, and the case must be open."] });
            }

            var now = clock.GetUtcNow();
            c.ClosedAt = now;
            c.CloseReason = request.Reason.Trim();
            c.UpdatedAt = now;
            db.RegulatoryCaseEvents.Add(new RegulatoryCaseEvent { CaseId = c.Id, Action = "closed", Actor = Actor(user), Note = c.CloseReason, At = now });
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return Results.Ok(await LoadAsync(db, id, now, options.CurrentValue.WarnBefore, ct).ConfigureAwait(false));
        });

        api.MapPost("/check", async (ReportingClockService service, CancellationToken ct) => await service.RunAsync(ct).ConfigureAwait(false));
    }

    private static async Task<CaseDto?> LoadAsync(AppDbContext db, Guid id, DateTimeOffset now, TimeSpan warnBefore, CancellationToken ct)
    {
        var c = await db.RegulatoryCases.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct).ConfigureAwait(false);
        if (c is null)
        {
            return null;
        }

        var history = await db.RegulatoryCaseEvents.Where(e => e.CaseId == id).OrderBy(e => e.At).ThenBy(e => e.Id)
            .Select(e => new CaseEventDto(e.Action, e.Stage, e.Actor, e.Note, e.At)).ToListAsync(ct).ConfigureAwait(false);
        var stages = ReportingClock.EvaluateAll(c, now, warnBefore);
        return new CaseDto(c, stages, c.ClosedAt is null ? ReportingClock.Next(c, now, warnBefore) : null, history);
    }

    /// <summary>Copies non-null fields onto the case, validating them. Returns the names of changed fields.</summary>
    private static async Task<List<string>> ApplyAsync(RegulatoryCase c, CaseFields f, AppDbContext db, DateTimeOffset now, Dictionary<string, string[]> errors, CancellationToken ct)
    {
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

    [LoggerMessage(Level = LogLevel.Warning, Message = "Webhook for new regulatory case {CaseId} failed")]
    private static partial void LogWebhookFailed(ILogger logger, Exception ex, Guid caseId);

    private static string Actor(ClaimsPrincipal user) => user.Identity?.Name ?? "unknown";

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max];
}
