using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Auth;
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
        var api = app.MapGroup("/api/regulatory-cases").RequireAuthorization(Policies.Api);

        api.MapGet("/", async (bool? open, RegulatoryCaseService cases, CancellationToken ct) =>
            await cases.ListAsync(open ?? true, ct).ConfigureAwait(false));

        api.MapPost("/", async (CreateCaseRequest request, AppDbContext db, ClaimsPrincipal user, TimeProvider clock, NotificationDispatcher notifier,
            RegulatoryCaseService cases, ILoggerFactory loggers, CancellationToken ct) =>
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

            return Results.Created($"/api/regulatory-cases/{c.Id}", await cases.GetAsync(c.Id, ct).ConfigureAwait(false));
        });

        api.MapGet("/{id:guid}", async (Guid id, RegulatoryCaseService cases, CancellationToken ct) =>
            await cases.GetAsync(id, ct).ConfigureAwait(false) is { } dto ? Results.Ok(dto) : Results.NotFound());

        api.MapPatch("/{id:guid}", async (Guid id, CaseFields request, AppDbContext db, ClaimsPrincipal user, TimeProvider clock,
            RegulatoryCaseService cases, CancellationToken ct) =>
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

            return Results.Ok(await cases.GetAsync(id, ct).ConfigureAwait(false));
        });

        api.MapPost("/{id:guid}/submissions", async (Guid id, SubmissionRequest request, RegulatoryCaseService cases, ClaimsPrincipal user, CancellationToken ct) =>
            ToResult(await cases.SubmitAsync(id, request, Actor(user), ct).ConfigureAwait(false)));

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

        api.MapPost("/{id:guid}/close", async (Guid id, CloseCaseRequest request, RegulatoryCaseService cases, ClaimsPrincipal user, CancellationToken ct) =>
            ToResult(await cases.CloseAsync(id, request.Reason, Actor(user), ct).ConfigureAwait(false)));

        api.MapPost("/check", async (ReportingClockService service, CancellationToken ct) => await service.RunAsync(ct).ConfigureAwait(false));
    }

    private static IResult ToResult(CaseChangeResult result)
        => result.NotFound ? Results.NotFound() : result.Errors.Count > 0 ? Results.ValidationProblem(result.Errors) : Results.Ok(result.Case);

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
