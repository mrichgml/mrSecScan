using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Auth;
using MrSecScan.Server.Data;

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
    StageDeadline? Next, DateTimeOffset? ClosedAt, Guid? ProjectId = null);

public sealed record CaseEventDto(string Action, string? Stage, string Actor, string? Note, DateTimeOffset At);

public sealed record CaseDto(RegulatoryCase Case, IReadOnlyList<StageDeadline> Stages, StageDeadline? Next, IReadOnlyList<CaseEventDto> History);

public static partial class RegulatoryEndpoints
{
    public static void MapRegulatory(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api/regulatory-cases").RequireAuthorization(Policies.Api);

        api.MapGet("/", async (bool? open, RegulatoryCaseService cases, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var list = await cases.ListAsync(open ?? true, ct).ConfigureAwait(false);
            var visible = new List<CaseSummaryDto>();
            foreach (var item in list)
            {
                if (await access.CanSeeLinkedAsync(user, item.ProjectId, Roles.Viewer, ct).ConfigureAwait(false))
                {
                    visible.Add(item);
                }
            }

            return Results.Ok(visible);
        });

        api.MapPost("/", async (CreateCaseRequest request, ClaimsPrincipal user, RegulatoryCaseService cases, ProjectAccessService access, AppDbContext db, CancellationToken ct) =>
        {
            var projectId = request.ProjectId;
            if (projectId is null && request.VulnerabilityReportId is { } reportId)
            {
                projectId = await db.VulnerabilityReports.Where(r => r.Id == reportId).Select(r => r.ProjectId).FirstOrDefaultAsync(ct).ConfigureAwait(false);
            }

            if (!await access.CanSeeLinkedAsync(user, projectId, Roles.Triager, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            var result = await cases.CreateAsync(request, Actor(user), ct).ConfigureAwait(false);
            return result.Errors.Count > 0
                ? Results.ValidationProblem(result.Errors)
                : Results.Created($"/api/regulatory-cases/{result.Case!.Case.Id}", result.Case);
        });

        api.MapGet("/{id:guid}", async (Guid id, RegulatoryCaseService cases, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var dto = await cases.GetAsync(id, ct).ConfigureAwait(false);
            if (dto is null)
            {
                return Results.NotFound();
            }

            return await access.CanSeeLinkedAsync(user, dto.Case.ProjectId, Roles.Viewer, ct).ConfigureAwait(false) ? Results.Ok(dto) : Results.Forbid();
        });

        api.MapPatch("/{id:guid}", async (Guid id, CaseFields request, AppDbContext db, ClaimsPrincipal user, TimeProvider clock,
            RegulatoryCaseService cases, ProjectAccessService access, CancellationToken ct) =>
        {
            var c = await db.RegulatoryCases.FindAsync([id], ct).ConfigureAwait(false);
            if (c is null)
            {
                return Results.NotFound();
            }

            if (!await access.CanSeeLinkedAsync(user, c.ProjectId, Roles.Triager, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            if (request.ProjectId is { } linked && !await access.AllowsAsync(user, linked, Roles.Triager, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            var now = clock.GetUtcNow();
            var errors = new Dictionary<string, string[]>();
            if (c.ClosedAt is not null)
            {
                errors["case"] = ["The case is closed."];
            }

            var oldAware = c.AwareAt;
            var changed = await cases.ApplyFieldsAsync(c, request, now, errors, ct).ConfigureAwait(false);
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

        api.MapPost("/{id:guid}/submissions", async (Guid id, SubmissionRequest request, RegulatoryCaseService cases, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var denied = await DenyCaseAsync(id, Roles.Triager, db, access, user, ct).ConfigureAwait(false);
            return denied ?? ToResult(await cases.SubmitAsync(id, request, Actor(user), ct).ConfigureAwait(false));
        });

        api.MapGet("/{id:guid}/draft", async (Guid id, string? stage, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var c = await db.RegulatoryCases.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct).ConfigureAwait(false);
            if (c is null)
            {
                return Results.NotFound();
            }

            if (!await access.CanSeeLinkedAsync(user, c.ProjectId, Roles.Viewer, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            return stage is not null && ReportStages.All.Contains(stage)
                ? Results.Text(RegulatoryDrafts.Build(c, stage), "text/plain; charset=utf-8")
                : Results.ValidationProblem(new Dictionary<string, string[]> { ["stage"] = [$"Stage must be one of: {string.Join(", ", ReportStages.All)}."] });
        });

        api.MapPost("/{id:guid}/close", async (Guid id, CloseCaseRequest request, RegulatoryCaseService cases, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var denied = await DenyCaseAsync(id, Roles.Triager, db, access, user, ct).ConfigureAwait(false);
            return denied ?? ToResult(await cases.CloseAsync(id, request.Reason, Actor(user), ct).ConfigureAwait(false));
        });

        api.MapPost("/check", async (ReportingClockService service, ClaimsPrincipal user, CancellationToken ct) =>
            ProjectAccessService.HasGlobal(user, Roles.Triager) ? Results.Ok(await service.RunAsync(ct).ConfigureAwait(false)) : Results.Forbid());
    }

    private static async Task<IResult?> DenyCaseAsync(Guid id, string needed, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct)
    {
        var row = await db.RegulatoryCases.AsNoTracking().Where(c => c.Id == id).Select(c => new { c.ProjectId }).FirstOrDefaultAsync(ct).ConfigureAwait(false);
        if (row is null)
        {
            return Results.NotFound();
        }

        return await access.CanSeeLinkedAsync(user, row.ProjectId, needed, ct).ConfigureAwait(false) ? null : Results.Forbid();
    }

    private static IResult ToResult(CaseChangeResult result)
        => result.NotFound ? Results.NotFound() : result.Errors.Count > 0 ? Results.ValidationProblem(result.Errors) : Results.Ok(result.Case);

    private static string Actor(ClaimsPrincipal user) => user.Identity?.Name ?? "unknown";
}
