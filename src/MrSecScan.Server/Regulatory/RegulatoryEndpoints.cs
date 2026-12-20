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

        api.MapPost("/", async (CreateCaseRequest request, ClaimsPrincipal user, RegulatoryCaseService cases, CancellationToken ct) =>
        {
            var result = await cases.CreateAsync(request, Actor(user), ct).ConfigureAwait(false);
            return result.Errors.Count > 0
                ? Results.ValidationProblem(result.Errors)
                : Results.Created($"/api/regulatory-cases/{result.Case!.Case.Id}", result.Case);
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

    private static string Actor(ClaimsPrincipal user) => user.Identity?.Name ?? "unknown";
}
