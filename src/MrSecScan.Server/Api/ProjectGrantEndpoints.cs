using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Auth;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Api;

public sealed record ProjectGrantRequest(string? SubjectKind, string? Subject, string? Role);

public sealed record ProjectGrantDto(Guid Id, Guid ProjectId, string SubjectKind, string Subject, string Role, DateTimeOffset CreatedAt, string CreatedBy);

/// <summary>Admin API for optional per-project role grants.</summary>
public static class ProjectGrantEndpoints
{
    public static void MapProjectGrants(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api/projects/{id:guid}/grants").RequireAuthorization(Policies.Api);

        api.MapGet("/", async (Guid id, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var denied = await DenyUnlessAdminAsync(id, db, access, user, ct).ConfigureAwait(false);
            if (denied is not null)
            {
                return denied;
            }

            var grants = await db.ProjectRoleGrants.AsNoTracking().Where(g => g.ProjectId == id)
                .OrderBy(g => g.SubjectKind).ThenBy(g => g.Subject)
                .Select(g => ToDto(g)).ToListAsync(ct).ConfigureAwait(false);
            return Results.Ok(grants);
        });

        api.MapPost("/", async (Guid id, ProjectGrantRequest request, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, TimeProvider clock, CancellationToken ct) =>
        {
            var denied = await DenyUnlessAdminAsync(id, db, access, user, ct).ConfigureAwait(false);
            if (denied is not null)
            {
                return denied;
            }

            var errors = Validate(request);
            if (errors.Count > 0)
            {
                return Results.ValidationProblem(errors);
            }

            var kind = request.SubjectKind!.Trim();
            var subject = request.Subject!.Trim();
            var role = request.Role!.Trim().ToLowerInvariant();
            if (await db.ProjectRoleGrants.AnyAsync(g => g.ProjectId == id && g.SubjectKind == kind && g.Subject == subject, ct).ConfigureAwait(false))
            {
                return Results.Conflict(new { error = "That subject already has a grant on this project." });
            }

            var grant = new ProjectRoleGrant
            {
                ProjectId = id,
                SubjectKind = kind,
                Subject = subject,
                Role = role,
                CreatedAt = clock.GetUtcNow(),
                CreatedBy = user.Identity?.Name ?? "unknown",
            };
            db.ProjectRoleGrants.Add(grant);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return Results.Created($"/api/projects/{id}/grants/{grant.Id}", ToDto(grant));
        });

        api.MapDelete("/{grantId:guid}", async (Guid id, Guid grantId, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var denied = await DenyUnlessAdminAsync(id, db, access, user, ct).ConfigureAwait(false);
            if (denied is not null)
            {
                return denied;
            }

            var grant = await db.ProjectRoleGrants.FirstOrDefaultAsync(g => g.Id == grantId && g.ProjectId == id, ct).ConfigureAwait(false);
            if (grant is null)
            {
                return Results.NotFound();
            }

            db.ProjectRoleGrants.Remove(grant);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return Results.NoContent();
        });
    }

    internal static Dictionary<string, string[]> Validate(ProjectGrantRequest request)
    {
        var errors = new Dictionary<string, string[]>();
        var kind = request.SubjectKind?.Trim() ?? string.Empty;
        if (!GrantSubjects.All.Contains(kind))
        {
            errors["subjectKind"] = ["Use user, group or apiKey."];
        }

        var subject = request.Subject?.Trim() ?? string.Empty;
        if (subject.Length is 0 or > 200)
        {
            errors["subject"] = ["Subject is required (max 200 characters)."];
        }

        var role = request.Role?.Trim().ToLowerInvariant() ?? string.Empty;
        if (!Roles.All.Contains(role))
        {
            errors["role"] = ["Role must be viewer, triager or admin."];
        }

        return errors;
    }

    internal static ProjectGrantDto ToDto(ProjectRoleGrant grant) =>
        new(grant.Id, grant.ProjectId, grant.SubjectKind, grant.Subject, grant.Role, grant.CreatedAt, grant.CreatedBy);

    private static async Task<IResult?> DenyUnlessAdminAsync(Guid projectId, AppDbContext db, ProjectAccessService access, ClaimsPrincipal user, CancellationToken ct)
    {
        if (!await db.Projects.AnyAsync(p => p.Id == projectId, ct).ConfigureAwait(false))
        {
            return Results.NotFound();
        }

        return await access.AllowsAsync(user, projectId, Roles.Admin, ct).ConfigureAwait(false) ? null : Results.Forbid();
    }
}
