using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Disclosure;

public sealed record ReportSummaryDto(Guid Id, string TrackingId, string Title, string AffectedProduct, string ReporterSeverity,
    bool ReportedActivelyExploited, string Status, DateTimeOffset ReceivedAt, DateTimeOffset UpdatedAt, Guid? ProjectId);

public sealed record ReportDto(Guid Id, string TrackingId, string Title, string Description, string AffectedProduct, string? AffectedVersions,
    string ReporterSeverity, bool ReportedActivelyExploited, string? ReporterName, string? ReporterEmail, string? CreditAs,
    string Status, string? NoteToReporter, Guid? ProjectId, DateTimeOffset ReceivedAt, DateTimeOffset UpdatedAt,
    IReadOnlyList<ReportEventDto> History);

public sealed record ReportEventDto(string? FromStatus, string ToStatus, string Actor, string? NoteToReporter, string? InternalNote, DateTimeOffset At);

/// <param name="Status">New status, or null to keep it.</param>
/// <param name="NoteToReporter">Shown on the reporter's status page; null keeps the current note.</param>
/// <param name="InternalNote">Kept in the history, never shown to the reporter.</param>
/// <param name="ProjectId">Project the report concerns; null keeps the current link.</param>
public sealed record ReportUpdateRequest(string? Status, string? NoteToReporter, string? InternalNote, Guid? ProjectId);

public static class PortalEndpoints
{
    /// <summary>Public: /.well-known/security.txt. Security team (API key): /api/reports.</summary>
    public static void MapDisclosure(this IEndpointRouteBuilder app)
    {
        app.MapGet("/.well-known/security.txt", (IOptions<PortalOptions> options, TimeProvider clock) =>
            options.Value.Enabled && SecurityTxt.Build(options.Value, clock.GetUtcNow()) is { } text
                ? Results.Text(text, "text/plain; charset=utf-8")
                : Results.NotFound());

        var api = app.MapGroup("/api/reports").RequireAuthorization();

        api.MapGet("/", async (string? status, AppDbContext db, CancellationToken ct) =>
        {
            var query = db.VulnerabilityReports.AsQueryable();
            if (status == "open")
            {
                query = query.Where(r => r.Status == ReportStatuses.Received || r.Status == ReportStatuses.Triaging || r.Status == ReportStatuses.Accepted);
            }
            else if (!string.IsNullOrEmpty(status))
            {
                query = query.Where(r => r.Status == status);
            }

            return await query.OrderByDescending(r => r.ReportedActivelyExploited).ThenByDescending(r => r.ReceivedAt).Take(500)
                .Select(r => new ReportSummaryDto(r.Id, r.TrackingId, r.Title, r.AffectedProduct, r.ReporterSeverity, r.ReportedActivelyExploited,
                    r.Status, r.ReceivedAt, r.UpdatedAt, r.ProjectId))
                .ToListAsync(ct).ConfigureAwait(false);
        });

        api.MapGet("/{id:guid}", async (Guid id, AppDbContext db, CancellationToken ct) =>
            await LoadAsync(db, id, ct).ConfigureAwait(false) is { } dto ? Results.Ok(dto) : Results.NotFound());

        api.MapPost("/{id:guid}", async (Guid id, ReportUpdateRequest request, AppDbContext db, ClaimsPrincipal user, TimeProvider clock, CancellationToken ct) =>
        {
            var report = await db.VulnerabilityReports.FindAsync([id], ct).ConfigureAwait(false);
            if (report is null)
            {
                return Results.NotFound();
            }

            var errors = new Dictionary<string, string[]>();
            if (request.Status is not null && !ReportStatuses.All.Contains(request.Status))
            {
                errors["status"] = [$"Status must be one of: {string.Join(", ", ReportStatuses.All)}."];
            }

            if (request.NoteToReporter?.Length > ReportLimits.Note || request.InternalNote?.Length > ReportLimits.Note)
            {
                errors["note"] = [$"Notes are limited to {ReportLimits.Note} characters."];
            }

            if (request.ProjectId is { } projectId && await db.Projects.FindAsync([projectId], ct).ConfigureAwait(false) is null)
            {
                errors["projectId"] = ["Unknown project."];
            }

            if (errors.Count > 0)
            {
                return Results.ValidationProblem(errors);
            }

            var now = clock.GetUtcNow();
            db.VulnerabilityReportEvents.Add(new VulnerabilityReportEvent
            {
                ReportId = report.Id,
                FromStatus = report.Status,
                ToStatus = request.Status ?? report.Status,
                Actor = user.Identity?.Name ?? "unknown",
                NoteToReporter = request.NoteToReporter,
                InternalNote = request.InternalNote,
                At = now,
            });
            report.Status = request.Status ?? report.Status;
            report.NoteToReporter = request.NoteToReporter ?? report.NoteToReporter;
            report.ProjectId = request.ProjectId ?? report.ProjectId;
            report.UpdatedAt = now;
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return Results.Ok(await LoadAsync(db, id, ct).ConfigureAwait(false));
        });
    }

    private static async Task<ReportDto?> LoadAsync(AppDbContext db, Guid id, CancellationToken ct)
    {
        var r = await db.VulnerabilityReports.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct).ConfigureAwait(false);
        if (r is null)
        {
            return null;
        }

        var history = await db.VulnerabilityReportEvents.Where(e => e.ReportId == id).OrderBy(e => e.At).ThenBy(e => e.Id)
            .Select(e => new ReportEventDto(e.FromStatus, e.ToStatus, e.Actor, e.NoteToReporter, e.InternalNote, e.At)).ToListAsync(ct).ConfigureAwait(false);
        return new ReportDto(r.Id, r.TrackingId, r.Title, r.Description, r.AffectedProduct, r.AffectedVersions, r.ReporterSeverity,
            r.ReportedActivelyExploited, r.ReporterName, r.ReporterEmail, r.CreditAs, r.Status, r.NoteToReporter, r.ProjectId,
            r.ReceivedAt, r.UpdatedAt, history);
    }

    /// <summary>Strict headers for the public pages: no scripts, no framing, no referrer, same-origin forms only.</summary>
    public static IApplicationBuilder UsePortalSecurityHeaders(this IApplicationBuilder app) => app.Use(async (context, next) =>
    {
        if (!context.Request.Path.StartsWithSegments("/api", StringComparison.Ordinal))
        {
            var headers = context.Response.Headers;
            headers.ContentSecurityPolicy = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'self'; frame-ancestors 'none'";
            headers.XContentTypeOptions = "nosniff";
            headers.XFrameOptions = "DENY";
            headers["Referrer-Policy"] = "no-referrer";
            headers["Cross-Origin-Opener-Policy"] = "same-origin";
        }

        await next().ConfigureAwait(false);
    });
}
