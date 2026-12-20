using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using MrSecScan.Server.Auth;
using MrSecScan.Server.Data;
using MrSecScan.Server.Ingestion;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Integrations.YouTrack;
using MrSecScan.Server.Kev;
using MrSecScan.Server.Notifications;
using MrSecScan.Server.RiskExpiry;
using MrSecScan.Core.Sbom;
using MrSecScan.Server.Sbom;
using MrSecScan.Server.Vex;

namespace MrSecScan.Server.Api;

public static class Endpoints
{
    private static readonly HashSet<string> Severities = ["critical", "high", "medium", "low", "info"];

    public static void MapMrSecScanApi(this IEndpointRouteBuilder app)
    {
        // Liveness: the process is up. Does not touch the database, so a database outage does not restart pods.
        app.MapGet("/health/live", () => Results.Ok(new { status = "ok" })).AllowAnonymous();

        // Readiness: the database is reachable.
        app.MapGet("/health", async (AppDbContext db, CancellationToken ct) =>
            await db.Database.CanConnectAsync(ct).ConfigureAwait(false) ? Results.Ok(new { status = "ok" }) : Results.StatusCode(503))
            .AllowAnonymous();

        var api = app.MapGroup("/api").RequireAuthorization(Policies.Api);

        api.MapGet("/components", async (string? purl, ComponentInventoryService inventory, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            if (!PurlQuery.TryParse(purl, out var query, out var error))
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["purl"] = [error!] });
            }

            var matches = await inventory.SearchAsync(query!, ct).ConfigureAwait(false);
            var visible = await access.VisibleProjectIdsAsync(user, ct).ConfigureAwait(false);
            if (visible is not null)
            {
                matches = matches.Where(m => visible.Contains(m.ProjectId)).ToList();
            }

            return Results.Ok(matches.Select(m => new ComponentUseDto(m.ProjectId, m.Project, m.Name, m.Version, m.Purl, m.Licence, m.Scope, m.ScanId, m.Commit)));
        });

        api.MapGet("/projects", async (AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var projects = await db.Projects.OrderBy(p => p.Name).ToListAsync(ct).ConfigureAwait(false);
            var visible = await access.VisibleProjectIdsAsync(user, ct).ConfigureAwait(false);
            if (visible is not null)
            {
                projects = projects.Where(p => visible.Contains(p.Id)).ToList();
            }

            return Results.Ok(projects.Select(ToDto));
        });

        api.MapPost("/projects", async (CreateProjectRequest request, AppDbContext db, ClaimsPrincipal user, CancellationToken ct) =>
        {
            if (!ProjectAccessService.HasGlobal(user, Roles.Triager))
            {
                return Results.Forbid();
            }

            if (string.IsNullOrWhiteSpace(request.Name) || request.Name.Length > 200)
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["name"] = ["Name is required (max 200 characters)."] });
            }

            var defaultBranch = BranchNames.Normalize(request.DefaultBranch ?? "main");
            if (defaultBranch is null || defaultBranch.Length > BranchNames.MaxLength)
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["defaultBranch"] = [$"Default branch is required (max {BranchNames.MaxLength} characters)."] });
            }

            if (await db.Projects.AnyAsync(p => p.Name == request.Name, ct).ConfigureAwait(false))
            {
                return Results.Conflict(new { error = $"Project '{request.Name}' already exists." });
            }

            var project = new Project { Name = request.Name, RepositoryUrl = request.RepositoryUrl, DefaultBranch = defaultBranch };
            db.Projects.Add(project);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return Results.Created($"/api/projects/{project.Id}", ToDto(project));
        });

        api.MapGet("/projects/{id:guid}", async (Guid id, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var project = await db.Projects.FindAsync([id], ct).ConfigureAwait(false);
            if (project is null)
            {
                return Results.NotFound();
            }

            return await access.AllowsAsync(user, id, Roles.Viewer, ct).ConfigureAwait(false) ? Results.Ok(ToDto(project)) : Results.Forbid();
        });

        api.MapPost("/scans", async (UploadScanRequest request, AppDbContext db, ScanIngestionService ingestion, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.Project) || request.Project.Length > 200 || string.IsNullOrWhiteSpace(request.Sarif))
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["project"] = ["Project and SARIF are required."] });
            }

            UploadedScan uploaded;
            var sbom = request.Sbom;
            try
            {
                uploaded = SarifReader.Read(request.Sarif);
                if (sbom is not null)
                {
                    using var parsed = JsonDocument.Parse(sbom);
                    sbom = SbomFormats.ForStorage(sbom);
                }
            }
            catch (Exception ex) when (ex is FormatException or JsonException or KeyNotFoundException or InvalidOperationException or IndexOutOfRangeException)
            {
                return Results.BadRequest(new { error = "Invalid SARIF or SBOM: " + ex.Message });
            }

            var existing = await db.Projects.AsNoTracking().FirstOrDefaultAsync(p => p.Name == request.Project, ct).ConfigureAwait(false);
            if (existing is null)
            {
                if (!ProjectAccessService.HasGlobal(user, Roles.Triager))
                {
                    return Results.Forbid();
                }
            }
            else if (!await access.AllowsAsync(user, existing.Id, Roles.Triager, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            var project = await GetOrCreateProjectAsync(db, request.Project, ct).ConfigureAwait(false);
            if (!await access.AllowsAsync(user, project.Id, Roles.Triager, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            var branch = BranchNames.Normalize(request.Branch ?? project.DefaultBranch);
            if (branch is null || branch.Length > BranchNames.MaxLength)
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["branch"] = [$"Branch is required (max {BranchNames.MaxLength} characters)."] });
            }

            var summary = await ingestion.IngestAsync(project, branch, request.Commit, uploaded, request.Sarif, sbom, Actor(user), ct).ConfigureAwait(false);
            return Results.Created($"/api/scans/{summary.ScanId}", summary);
        }).DisableAntiforgery();

        api.MapPut("/projects/{id:guid}/youtrack", async (Guid id, YouTrackSettingsRequest request, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var project = await db.Projects.FindAsync([id], ct).ConfigureAwait(false);
            if (project is null)
            {
                return Results.NotFound();
            }

            if (!await access.AllowsAsync(user, id, Roles.Admin, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            var minSeverity = request.MinSeverity ?? "high";
            if (!Severities.Contains(minSeverity))
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["minSeverity"] = ["Use critical, high, medium, low or info."] });
            }

            if (request.Project is { } shortName && (shortName.Length is 0 or > 100 || !shortName.All(c => char.IsLetterOrDigit(c) || c is '_' or '-')))
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["project"] = ["Use the YouTrack project short name (letters, digits, _ and -)."] });
            }

            project.YouTrackProject = request.Project;
            project.YouTrackMinSeverity = minSeverity;
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return Results.Ok(ToDto(project));
        });

        api.MapPut("/projects/{id:guid}/notifications", async (Guid id, NotificationSettingsRequest request, AppDbContext db, Microsoft.Extensions.Options.IOptionsMonitor<NotificationOptions> options, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var project = await db.Projects.FindAsync([id], ct).ConfigureAwait(false);
            if (project is null)
            {
                return Results.NotFound();
            }

            if (!await access.AllowsAsync(user, id, Roles.Admin, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            var url = string.IsNullOrWhiteSpace(request.WebhookUrl) ? null : request.WebhookUrl.Trim();
            if (url is { Length: > 500 })
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["webhookUrl"] = ["Webhook URL is too long (max 500 characters)."] });
            }

            if (url is not null)
            {
                if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && options.CurrentValue.AllowHttp)))
                {
                    return Results.ValidationProblem(new Dictionary<string, string[]> { ["webhookUrl"] = ["Webhook URL must be https (or http when AllowHttp is set)."] });
                }
            }

            var format = string.IsNullOrWhiteSpace(request.WebhookFormat) ? null : request.WebhookFormat.Trim().ToLowerInvariant();
            if (format is not null && !WebhookFormats.IsKnown(format))
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["webhookFormat"] = ["Use slack or teams."] });
            }

            project.NotificationWebhookUrl = url;
            project.NotificationWebhookFormat = format;
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return Results.Ok(ToDto(project));
        });

        api.MapPost("/notifications/digest", async (NotificationDispatcher dispatcher, ClaimsPrincipal user, CancellationToken ct) =>
            ProjectAccessService.HasGlobal(user, Roles.Triager)
                ? Results.Ok(new { sent = await dispatcher.SendDigestAsync(ct).ConfigureAwait(false) })
                : Results.Forbid());

        api.MapPost("/projects/{id:guid}/youtrack/sync", async (Guid id, AppDbContext db, YouTrackSyncService sync, Microsoft.Extensions.Options.IOptionsMonitor<YouTrackOptions> options, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var project = await db.Projects.FindAsync([id], ct).ConfigureAwait(false);
            if (project is null)
            {
                return Results.NotFound();
            }

            if (!await access.AllowsAsync(user, id, Roles.Triager, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            if (!options.CurrentValue.IsConfigured)
            {
                return Results.Problem("YouTrack is not configured on this server (MrSecScan:YouTrack:BaseUrl and Token).", statusCode: 409);
            }

            return Results.Ok(await sync.SyncAsync(project, ct).ConfigureAwait(false));
        });

        api.MapGet("/projects/{id:guid}/scans", async (Guid id, int? skip, int? take, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            if (await db.Projects.AnyAsync(p => p.Id == id, ct).ConfigureAwait(false)
                && !await access.AllowsAsync(user, id, Roles.Viewer, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            return Results.Ok(await db.Scans.Where(s => s.ProjectId == id).OrderByDescending(s => s.UploadedAt).ThenByDescending(s => s.Id)
                .Skip(Math.Max(skip ?? 0, 0)).Take(Math.Clamp(take ?? 100, 1, 500))
                .Select(s => new ScanDto(s.Id, s.ProjectId, s.Branch, s.Commit, s.UploadedAt, s.UploadedBy, s.Engines, s.TotalFindings, s.NewFindings, s.FixedFindings, s.ReopenedFindings, s.Sbom != null))
                .ToListAsync(ct).ConfigureAwait(false));
        });

        api.MapGet("/scans/{id:guid}/sarif", async (Guid id, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var scan = await db.Scans.AsNoTracking().Where(s => s.Id == id).Select(s => new { s.ProjectId, s.Sarif }).FirstOrDefaultAsync(ct).ConfigureAwait(false);
            if (scan is null)
            {
                return Results.NotFound();
            }

            return await access.AllowsAsync(user, scan.ProjectId, Roles.Viewer, ct).ConfigureAwait(false)
                ? Results.Text(scan.Sarif, "application/sarif+json")
                : Results.Forbid();
        });

        api.MapGet("/scans/{id:guid}/sbom", async (Guid id, string? format, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            format = string.IsNullOrEmpty(format) ? "cyclonedx" : format.ToLowerInvariant();
            if (format is not ("cyclonedx" or "spdx"))
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["format"] = ["Format must be cyclonedx or spdx."] });
            }

            var scan = await db.Scans.AsNoTracking().Where(s => s.Id == id).Select(s => new { s.ProjectId, s.Sbom }).FirstOrDefaultAsync(ct).ConfigureAwait(false);
            if (scan is null || scan.Sbom is null)
            {
                return Results.NotFound();
            }

            if (!await access.AllowsAsync(user, scan.ProjectId, Roles.Viewer, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            var sbom = scan.Sbom;

            if (format == "cyclonedx")
            {
                return Results.Text(sbom, SbomFormats.CycloneDxMediaType);
            }

            try
            {
                return Results.Text(SbomFormats.ToSpdx(sbom), SbomFormats.SpdxMediaType);
            }
            catch (Exception ex) when (ex is FormatException or JsonException)
            {
                return Results.BadRequest(new { error = "The stored SBOM cannot be exported as SPDX: " + ex.Message });
            }
        });

        api.MapGet("/projects/{id:guid}/findings", async (Guid id, string? state, string? severity, string? kind, string? path, bool? includeDuplicates, int? skip, int? take, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            if (await db.Projects.AnyAsync(p => p.Id == id, ct).ConfigureAwait(false)
                && !await access.AllowsAsync(user, id, Roles.Viewer, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            var query = db.Findings.Where(f => f.ProjectId == id);
            if (includeDuplicates != true)
            {
                query = query.Where(f => f.DuplicateOfId == null);
            }

            if (state == "open")
            {
                query = query.Where(f => FindingStates.Open.Contains(f.State));
            }
            else if (!string.IsNullOrEmpty(state))
            {
                query = query.Where(f => f.State == state);
            }

            if (!string.IsNullOrEmpty(severity))
            {
                query = query.Where(f => f.Severity == severity);
            }

            if (!string.IsNullOrEmpty(kind))
            {
                query = query.Where(f => f.Kind == kind);
            }

            if (!string.IsNullOrEmpty(path))
            {
                query = query.Where(f => f.Path == path);
            }

            return Results.Ok(await query.OrderBy(f => f.Severity == "critical" ? 0 : f.Severity == "high" ? 1 : f.Severity == "medium" ? 2 : f.Severity == "low" ? 3 : 4)
                .ThenBy(f => f.Path).ThenBy(f => f.Line)
                .Skip(Math.Max(skip ?? 0, 0)).Take(Math.Clamp(take ?? 100, 1, 500))
                .Select(f => ToDto(f)).ToListAsync(ct).ConfigureAwait(false));
        });

        api.MapGet("/projects/{id:guid}/vex", async (Guid id, string? format, VexService vex, IOptions<VexOptions> options, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            if (!await db.Projects.AnyAsync(p => p.Id == id, ct).ConfigureAwait(false))
            {
                return Results.NotFound();
            }

            if (!await access.AllowsAsync(user, id, Roles.Viewer, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            format = string.IsNullOrEmpty(format) ? "cyclonedx" : format.ToLowerInvariant();
            if (format is not ("cyclonedx" or "csaf"))
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["format"] = ["Format must be cyclonedx or csaf."] });
            }

            var input = await vex.LoadAsync(id, ct).ConfigureAwait(false);
            if (input is null)
            {
                return Results.NotFound();
            }

            return format == "csaf"
                ? Results.Text(CsafVexWriter.Write(input, options.Value), CsafVexWriter.MediaType)
                : Results.Text(CycloneDxVexWriter.Write(input), CycloneDxVexWriter.MediaType);
        });

        api.MapGet("/accepted-risks", async (int? expiringWithinDays, AppDbContext db, TimeProvider clock, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var query = db.Findings.Where(f => f.State == FindingStates.AcceptedRisk);
            var visible = await access.VisibleProjectIdsAsync(user, ct).ConfigureAwait(false);
            if (visible is not null)
            {
                query = query.Where(f => visible.Contains(f.ProjectId));
            }

            if (expiringWithinDays is { } days)
            {
                var until = DateOnly.FromDateTime(clock.GetUtcNow().UtcDateTime).AddDays(Math.Max(days, 0));
                query = query.Where(f => f.AcceptedRiskExpires <= until);
            }

            return await query.OrderBy(f => f.AcceptedRiskExpires).ThenBy(f => f.Path).Take(1000)
                .Select(f => ToDto(f)).ToListAsync(ct).ConfigureAwait(false);
        });

        api.MapPost("/accepted-risks/check", async (RiskExpiryService service, ClaimsPrincipal user, CancellationToken ct) =>
            ProjectAccessService.HasGlobal(user, Roles.Triager)
                ? Results.Ok(await service.RunAsync(ct).ConfigureAwait(false))
                : Results.Forbid());

        api.MapGet("/kev", async (KevRefreshService service, CancellationToken ct) =>
        {
            var status = await service.StatusAsync(ct).ConfigureAwait(false);
            return Results.Ok(new KevStatusDto(status.Entries, status.FetchedAt, status.Source));
        });

        api.MapPost("/kev/refresh", async (KevRefreshService service, ClaimsPrincipal user, CancellationToken ct) =>
        {
            if (!ProjectAccessService.HasGlobal(user, Roles.Triager))
            {
                return Results.Forbid();
            }

            var result = await service.RunAsync(ct).ConfigureAwait(false);
            var body = new KevRefreshDto(result.Entries, result.Flagged, result.FetchedAt, result.Source, result.Error);
            return result.Error is null ? Results.Ok(body) : Results.Json(body, statusCode: StatusCodes.Status502BadGateway);
        });

        api.MapGet("/findings/{id:guid}", async (Guid id, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var finding = await db.Findings.FindAsync([id], ct).ConfigureAwait(false);
            if (finding is null)
            {
                return Results.NotFound();
            }

            return await access.AllowsAsync(user, finding.ProjectId, Roles.Viewer, ct).ConfigureAwait(false) ? Results.Ok(ToDto(finding)) : Results.Forbid();
        });

        api.MapGet("/findings/{id:guid}/duplicates", async (Guid id, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var finding = await db.Findings.AsNoTracking().FirstOrDefaultAsync(f => f.Id == id, ct).ConfigureAwait(false);
            if (finding is null)
            {
                return Results.Ok(Array.Empty<FindingDto>());
            }

            if (!await access.AllowsAsync(user, finding.ProjectId, Roles.Viewer, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            return Results.Ok(await db.Findings.Where(f => f.DuplicateOfId == id).OrderBy(f => f.Engine).Select(f => ToDto(f)).ToListAsync(ct).ConfigureAwait(false));
        });

        api.MapGet("/findings/{id:guid}/history", async (Guid id, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var finding = await db.Findings.AsNoTracking().FirstOrDefaultAsync(f => f.Id == id, ct).ConfigureAwait(false);
            if (finding is null)
            {
                return Results.Ok(Array.Empty<TriageEventDto>());
            }

            if (!await access.AllowsAsync(user, finding.ProjectId, Roles.Viewer, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            return Results.Ok(await db.TriageEvents.Where(t => t.FindingId == id).OrderBy(t => t.At).ThenBy(t => t.Id)
                .Select(t => new TriageEventDto(t.FromState, t.ToState, t.Actor, t.Reason, t.At)).ToListAsync(ct).ConfigureAwait(false));
        });

        api.MapPost("/findings/{id:guid}/triage", async (Guid id, TriageRequest request, TriageService triage, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var finding = await db.Findings.AsNoTracking().FirstOrDefaultAsync(f => f.Id == id, ct).ConfigureAwait(false);
            if (finding is null)
            {
                return Results.NotFound();
            }

            if (!await access.AllowsAsync(user, finding.ProjectId, Roles.Triager, ct).ConfigureAwait(false))
            {
                return Results.Forbid();
            }

            var result = await triage.ApplyAsync(id, request, Actor(user), ct).ConfigureAwait(false);
            if (result.NotFound)
            {
                return Results.NotFound();
            }

            if (result.Errors.Count > 0)
            {
                return Results.ValidationProblem(result.Errors);
            }

            if (result.Conflict)
            {
                return Results.Conflict(new { error = "Finding is fixed; it can only be reopened by a scan." });
            }

            return Results.Ok(ToDto(result.Finding!));
        });
    }

    internal static Dictionary<string, string[]> ValidateTriage(TriageRequest request, DateOnly today) => TriageService.Validate(request, today);

    /// <summary>
    /// Returns the named project, creating it on first upload. Two uploads for a new name can both miss the
    /// lookup and insert; the unique index on <see cref="Project.Name"/> rejects the loser, which then reads the winner.
    /// </summary>
    private static async Task<Project> GetOrCreateProjectAsync(AppDbContext db, string name, CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var existing = await db.Projects.FirstOrDefaultAsync(p => p.Name == name, cancellationToken).ConfigureAwait(false);
            if (existing is not null)
            {
                return existing;
            }

            var created = new Project { Name = name };
            db.Projects.Add(created);
            try
            {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
                return created;
            }
            catch (DbUpdateException ex) when (IsProjectNameConflict(ex))
            {
                // The failed insert stays tracked; drop it so the next lookup reads the row the other upload committed.
                db.ChangeTracker.Clear();
            }
        }

        return await db.Projects.FirstAsync(p => p.Name == name, cancellationToken).ConfigureAwait(false);
    }

    private static bool IsProjectNameConflict(DbUpdateException exception) =>
        exception.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: "IX_Projects_Name" };

    private static string Actor(ClaimsPrincipal user) => user.Identity?.Name ?? "unknown";

    private static ProjectDto ToDto(Project p) => new(p.Id, p.Name, p.RepositoryUrl, p.DefaultBranch, p.CreatedAt, p.YouTrackProject, p.YouTrackMinSeverity,
        !string.IsNullOrWhiteSpace(p.NotificationWebhookUrl), p.NotificationWebhookFormat);

    internal static FindingDto ToDto(Finding f) => new(f.Id, f.ProjectId, f.Fingerprint, f.Kind, f.Engine, f.RuleId, f.Title, f.Severity, f.State,
        f.StateReason, f.AcceptedRiskExpires, f.Path, f.Line, f.Cwes, f.Purl, f.FirstSeen, f.LastSeen, f.YouTrackIssueId, f.YouTrackLastState,
        f.Aliases, f.FixedVersions, f.VexJustification, f.DuplicateOfId, f.IntroducedCommit, f.FixedCommit, f.KnownExploited);
}
