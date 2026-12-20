using Microsoft.AspNetCore.Authorization;

namespace MrSecScan.Server.Auth;

/// <summary>mrSecScan roles. Each includes the ones below it.</summary>
public static class Roles
{
    /// <summary>Read findings, reports and cases.</summary>
    public const string Viewer = "viewer";

    /// <summary>Viewer, plus triage findings, upload scans, handle reports and reporting-clock cases.</summary>
    public const string Triager = "triager";

    /// <summary>Triager, plus integration settings (for example YouTrack per project).</summary>
    public const string Admin = "admin";

    public static readonly IReadOnlyList<string> All = [Viewer, Triager, Admin];

    /// <summary>The role and every role below it, so <c>IsInRole</c> works for "at least".</summary>
    public static IEnumerable<string> Expand(string role) => role switch
    {
        Admin => [Admin, Triager, Viewer],
        Triager => [Triager, Viewer],
        Viewer => [Viewer],
        _ => [],
    };
}

public static class Policies
{
    /// <summary>API (X-Api-Key): viewer for GET and HEAD, triager for everything else.</summary>
    public const string Api = "api";

    /// <summary>API (X-Api-Key) with the admin role.</summary>
    public const string ApiAdmin = "api-admin";

    /// <summary>Staff pages (signed-in person) with at least the viewer role.</summary>
    public const string StaffViewer = "staff-viewer";

    /// <summary>Staff pages with at least the triager role.</summary>
    public const string StaffTriager = "staff-triager";
}

/// <summary>Read-only methods need <see cref="Roles.Viewer"/>; changes need <see cref="Roles.Triager"/>.</summary>
public sealed class ApiAccessRequirement : IAuthorizationRequirement;

/// <summary>
/// A global role is enough. Otherwise a project grant of the needed level lets the request reach the handler,
/// which checks the project named by the route.
/// </summary>
public sealed class ApiAccessHandler(ProjectAccessService access) : AuthorizationHandler<ApiAccessRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, ApiAccessRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);
        var method = context.Resource is HttpContext http ? http.Request.Method : HttpMethods.Post;
        var needed = HttpMethods.IsGet(method) || HttpMethods.IsHead(method) ? Roles.Viewer : Roles.Triager;
        if (ProjectAccessService.HasGlobal(context.User, needed)
            || await access.HasGrantAtLeastAsync(context.User, needed, CancellationToken.None).ConfigureAwait(false))
        {
            context.Succeed(requirement);
        }
    }
}
