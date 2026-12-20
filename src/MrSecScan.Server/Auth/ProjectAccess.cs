using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Auth;

/// <summary>Claims kept on the staff cookie and the API-key ticket so project grants can match the caller.</summary>
public static class AccessClaims
{
    /// <summary>One value of the OIDC role or group claim.</summary>
    public const string Group = "mrsecscan:group";

    /// <summary>Database API key id. Configuration keys have no id.</summary>
    public const string ApiKeyId = "mrsecscan:api-key-id";
}

/// <summary>
/// Effective role on a project: the higher of the caller's global role and any grant for that user, group or API key.
/// A global role is the fallback when no grant matches.
/// </summary>
public sealed class ProjectAccessService(AppDbContext db)
{
    private List<ProjectRoleGrant>? _grants;

    public static string? GlobalRole(ClaimsPrincipal user)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (user.IsInRole(Roles.Admin))
        {
            return Roles.Admin;
        }

        if (user.IsInRole(Roles.Triager))
        {
            return Roles.Triager;
        }

        return user.IsInRole(Roles.Viewer) ? Roles.Viewer : null;
    }

    public static bool HasGlobal(ClaimsPrincipal user, string needed) => Rank(GlobalRole(user)) >= Rank(needed);

    public static int Rank(string? role) => role switch
    {
        Roles.Admin => 3,
        Roles.Triager => 2,
        Roles.Viewer => 1,
        _ => 0,
    };

    public static string? Higher(string? left, string? right) => Rank(left) >= Rank(right) ? left : right;

    /// <summary>True when the caller has a global role or at least one project grant.</summary>
    public async Task<bool> HasAnyAccessAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        if (GlobalRole(user) is not null)
        {
            return true;
        }

        var grants = await GrantsAsync(cancellationToken).ConfigureAwait(false);
        return grants.Any(g => Matches(user, g));
    }

    /// <summary>True when some grant gives at least <paramref name="needed"/>, ignoring which project.</summary>
    public async Task<bool> HasGrantAtLeastAsync(ClaimsPrincipal user, string needed, CancellationToken cancellationToken)
    {
        var grants = await GrantsAsync(cancellationToken).ConfigureAwait(false);
        return grants.Any(g => Matches(user, g) && Rank(g.Role) >= Rank(needed));
    }

    public async Task<string?> EffectiveRoleAsync(ClaimsPrincipal user, Guid projectId, CancellationToken cancellationToken)
    {
        var role = GlobalRole(user);
        var grants = await GrantsAsync(cancellationToken).ConfigureAwait(false);
        foreach (var grant in grants)
        {
            if (grant.ProjectId == projectId && Matches(user, grant))
            {
                role = Higher(role, grant.Role);
            }
        }

        return role;
    }

    public async Task<bool> AllowsAsync(ClaimsPrincipal user, Guid projectId, string needed, CancellationToken cancellationToken) =>
        Rank(await EffectiveRoleAsync(user, projectId, cancellationToken).ConfigureAwait(false)) >= Rank(needed);

    /// <summary>
    /// Project ids the caller may view. Null means every project, because the global role is at least viewer.
    /// </summary>
    public async Task<HashSet<Guid>?> VisibleProjectIdsAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        if (HasGlobal(user, Roles.Viewer))
        {
            return null;
        }

        var grants = await GrantsAsync(cancellationToken).ConfigureAwait(false);
        return grants.Where(g => Matches(user, g) && Rank(g.Role) >= Rank(Roles.Viewer)).Select(g => g.ProjectId).ToHashSet();
    }

    public async Task<bool> CanSeeLinkedAsync(ClaimsPrincipal user, Guid? projectId, string needed, CancellationToken cancellationToken)
    {
        if (projectId is { } id)
        {
            return await AllowsAsync(user, id, needed, cancellationToken).ConfigureAwait(false);
        }

        return HasGlobal(user, needed);
    }

    internal static bool Matches(ClaimsPrincipal user, ProjectRoleGrant grant)
    {
        if (grant.SubjectKind == GrantSubjects.User)
        {
            var subject = user.FindFirst("sub")?.Value;
            return subject is not null && string.Equals(subject, grant.Subject, StringComparison.Ordinal);
        }

        if (grant.SubjectKind == GrantSubjects.Group)
        {
            return user.FindAll(AccessClaims.Group).Any(c => string.Equals(c.Value, grant.Subject, StringComparison.Ordinal));
        }

        if (grant.SubjectKind == GrantSubjects.ApiKey)
        {
            if (string.Equals(user.Identity?.Name, grant.Subject, StringComparison.Ordinal))
            {
                return true;
            }

            var id = user.FindFirst(AccessClaims.ApiKeyId)?.Value;
            return id is not null && string.Equals(id, grant.Subject, StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private async Task<List<ProjectRoleGrant>> GrantsAsync(CancellationToken cancellationToken) =>
        _grants ??= await db.ProjectRoleGrants.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
}

/// <summary>Staff pages: a global viewer, or a signed-in person who has at least one project grant.</summary>
public sealed class StaffAccessRequirement : IAuthorizationRequirement;

public sealed class StaffAccessHandler(ProjectAccessService access) : AuthorizationHandler<StaffAccessRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, StaffAccessRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.User.Identity?.IsAuthenticated != true)
        {
            return;
        }

        if (await access.HasAnyAccessAsync(context.User, CancellationToken.None).ConfigureAwait(false))
        {
            context.Succeed(requirement);
        }
    }
}

/// <summary>Staff pages that change data: a global triager, or a triager grant on some project. The page checks the project.</summary>
public sealed class StaffTriagerRequirement : IAuthorizationRequirement;

public sealed class StaffTriagerHandler(ProjectAccessService access) : AuthorizationHandler<StaffTriagerRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, StaffTriagerRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (ProjectAccessService.HasGlobal(context.User, Roles.Triager)
            || await access.HasGrantAtLeastAsync(context.User, Roles.Triager, CancellationToken.None).ConfigureAwait(false))
        {
            context.Succeed(requirement);
        }
    }
}
