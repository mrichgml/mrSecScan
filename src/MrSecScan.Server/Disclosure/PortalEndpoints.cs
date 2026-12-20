using System.Security.Claims;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Auth;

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

        var api = app.MapGroup("/api/reports").RequireAuthorization(Policies.Api);

        api.MapGet("/", async (string? status, ReportService reports, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var list = await reports.ListAsync(status, ct).ConfigureAwait(false);
            var visible = new List<ReportSummaryDto>();
            foreach (var report in list)
            {
                if (await access.CanSeeLinkedAsync(user, report.ProjectId, Roles.Viewer, ct).ConfigureAwait(false))
                {
                    visible.Add(report);
                }
            }

            return Results.Ok(visible);
        });

        api.MapGet("/{id:guid}", async (Guid id, ReportService reports, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var dto = await reports.GetAsync(id, ct).ConfigureAwait(false);
            if (dto is null)
            {
                return Results.NotFound();
            }

            return await access.CanSeeLinkedAsync(user, dto.ProjectId, Roles.Viewer, ct).ConfigureAwait(false) ? Results.Ok(dto) : Results.Forbid();
        });

        api.MapPost("/{id:guid}", async (Guid id, ReportUpdateRequest request, ReportService reports, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var current = await reports.GetAsync(id, ct).ConfigureAwait(false);
            if (current is null)
            {
                return Results.NotFound();
            }

            if (!await access.CanSeeLinkedAsync(user, current.ProjectId, Roles.Triager, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            if (request.ProjectId is { } linked && !await access.AllowsAsync(user, linked, Roles.Triager, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            var result = await reports.UpdateAsync(id, request, user.Identity?.Name ?? "unknown", ct).ConfigureAwait(false);
            return result.NotFound ? Results.NotFound()
                : result.Errors.Count > 0 ? Results.ValidationProblem(result.Errors)
                : Results.Ok(result.Report);
        });
    }

    /// <summary>
    /// Strict headers for the portal pages: no scripts, no framing, no referrer, same-origin forms only. Staff pages are
    /// never cached, and their forms may also go to the OIDC provider (sign-out redirects there).
    /// </summary>
    public static IApplicationBuilder UsePortalSecurityHeaders(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var oidc = app.ApplicationServices.GetRequiredService<IOptions<OidcOptions>>().Value;
        var provider = oidc.IsConfigured ? " " + new Uri(oidc.Authority!).GetLeftPart(UriPartial.Authority) : string.Empty;
        return app.Use(async (context, next) =>
        {
            var path = context.Request.Path;
            if (!path.StartsWithSegments("/api", StringComparison.Ordinal))
            {
                var staff = path.StartsWithSegments("/staff", StringComparison.Ordinal);
                var headers = context.Response.Headers;
                headers.ContentSecurityPolicy = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'"
                    + (staff ? provider : string.Empty) + "; base-uri 'self'; frame-ancestors 'none'";
                headers.XContentTypeOptions = "nosniff";
                headers.XFrameOptions = "DENY";
                headers["Referrer-Policy"] = "no-referrer";
                headers["Cross-Origin-Opener-Policy"] = "same-origin";
                if (staff)
                {
                    headers.CacheControl = "no-store";
                }
            }

            await next().ConfigureAwait(false);
        });
    }
}
