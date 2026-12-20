using System.Security.Claims;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace MrSecScan.Server.Auth;

/// <summary>
/// Sign-in for people through an OpenID Connect provider (Keycloak, Authentik, Microsoft Entra ID, Okta, Google, ...).
/// Section <c>MrSecScan:Oidc</c>. Without an Authority, the staff pages are off and only API keys work.
/// </summary>
public sealed class OidcOptions
{
    public const string Section = "MrSecScan:Oidc";

    /// <summary>Issuer URL, for example https://keycloak.example.com/realms/acme. Must be https.</summary>
    public string? Authority { get; set; }

    public string? ClientId { get; set; }

    /// <summary>Client secret for a confidential client. Leave empty for a public client (PKCE is always used).</summary>
    public string? ClientSecret { get; set; }

    /// <summary>Claim in the ID token (or user info) that carries the person's groups or roles.</summary>
    public string RoleClaimType { get; set; } = "roles";

    /// <summary>Values of <see cref="RoleClaimType"/> that grant the admin role.</summary>
    public IList<string> AdminValues { get; } = [];

    public IList<string> TriagerValues { get; } = [];

    public IList<string> ViewerValues { get; } = [];

    /// <summary>Also read claims from the user info endpoint (some providers leave groups out of the ID token).</summary>
    public bool GetClaimsFromUserInfoEndpoint { get; set; }

    /// <summary>Only for a local test provider on http. Never in production.</summary>
    public bool AllowHttpAuthority { get; set; }

    /// <summary>How long a staff session lasts without activity.</summary>
    public int SessionHours { get; set; } = 8;

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Authority) && !string.IsNullOrWhiteSpace(ClientId);

    /// <summary>mrSecScan roles for the values of the role claim; highest role wins, lower ones are implied.</summary>
    public IReadOnlyList<string> MapRoles(IEnumerable<string> values)
    {
        var set = values.Where(v => !string.IsNullOrWhiteSpace(v)).ToHashSet(StringComparer.Ordinal);
        var role = AdminValues.Any(set.Contains) ? Roles.Admin
            : TriagerValues.Any(set.Contains) ? Roles.Triager
            : ViewerValues.Any(set.Contains) ? Roles.Viewer
            : null;
        return role is null ? [] : Roles.Expand(role).ToList();
    }
}

public static class StaffAuthentication
{
    public const string CookieScheme = "Staff";
    public const string OidcScheme = "oidc";
    public const string SignInPath = "/staff/signin";

    public static IServiceCollection AddMrSecScanAuthentication(this IServiceCollection services, IConfiguration configuration)
    {
        var oidc = configuration.GetSection(OidcOptions.Section).Get<OidcOptions>() ?? new OidcOptions();
        services.Configure<OidcOptions>(configuration.GetSection(OidcOptions.Section));

        var auth = services.AddAuthentication(ApiKeyAuthenticationHandler.SchemeName)
            .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(ApiKeyAuthenticationHandler.SchemeName, null)
            .AddCookie(CookieScheme, o =>
            {
                o.Cookie.Name = "mrsecscan-staff";
                o.Cookie.HttpOnly = true;
                o.Cookie.SameSite = SameSiteMode.Lax;
                o.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
                o.Cookie.Path = "/staff";
                o.ExpireTimeSpan = TimeSpan.FromHours(Math.Clamp(oidc.SessionHours, 1, 24));
                o.SlidingExpiration = true;
                o.LoginPath = SignInPath;
                o.AccessDeniedPath = "/staff/denied";
                if (oidc.IsConfigured)
                {
                    o.ForwardChallenge = OidcScheme;
                }
            });

        if (oidc.IsConfigured)
        {
            var authority = new Uri(oidc.Authority!);
            if (authority.Scheme != Uri.UriSchemeHttps && !oidc.AllowHttpAuthority)
            {
                throw new InvalidOperationException("MrSecScan:Oidc:Authority must be an https URL.");
            }

            auth.AddOpenIdConnect(OidcScheme, o =>
            {
                o.Authority = oidc.Authority;
                o.ClientId = oidc.ClientId;
                o.ClientSecret = string.IsNullOrWhiteSpace(oidc.ClientSecret) ? null : oidc.ClientSecret;
                o.RequireHttpsMetadata = !oidc.AllowHttpAuthority;
                o.ResponseType = OpenIdConnectResponseType.Code;
                // Query mode keeps the callback a top-level GET, so SameSite=Lax correlation cookies work over http in
                // development and the strict CSP form-action does not get in the way.
                o.ResponseMode = OpenIdConnectResponseMode.Query;
                o.UsePkce = true;
                o.SignInScheme = CookieScheme;
                o.CallbackPath = "/staff/signin-oidc";
                o.SignedOutCallbackPath = "/staff/signout-callback-oidc";
                o.SignedOutRedirectUri = "/";
                o.SaveTokens = false;
                o.MapInboundClaims = false;
                o.GetClaimsFromUserInfoEndpoint = oidc.GetClaimsFromUserInfoEndpoint;
                o.Scope.Clear();
                o.Scope.Add("openid");
                o.Scope.Add("profile");
                o.Scope.Add("email");
                o.CorrelationCookie.Path = "/staff";
                o.NonceCookie.Path = "/staff";
                o.Events.OnTokenValidated = ctx =>
                {
                    ctx.Principal = BuildPrincipal(ctx.Principal!, oidc);
                    return Task.CompletedTask;
                };
                o.Events.OnUserInformationReceived = ctx =>
                {
                    // Roles may come only from user info; add them to the identity before it is rebuilt.
                    if (ctx.Principal?.Identity is ClaimsIdentity identity
                        && ctx.User.RootElement.TryGetProperty(oidc.RoleClaimType, out var value))
                    {
                        var values = value.ValueKind == System.Text.Json.JsonValueKind.Array
                            ? value.EnumerateArray().Select(v => v.ToString())
                            : [value.ToString()];
                        foreach (var v in values)
                        {
                            identity.AddClaim(new Claim(oidc.RoleClaimType, v));
                        }

                        ctx.Principal = BuildPrincipal(ctx.Principal, oidc);
                    }

                    return Task.CompletedTask;
                };
            });
        }

        services.AddScoped<ProjectAccessService>();
        services.AddScoped<IAuthorizationHandler, ApiAccessHandler>();
        services.AddScoped<IAuthorizationHandler, StaffAccessHandler>();
        services.AddScoped<IAuthorizationHandler, StaffTriagerHandler>();
        services.AddAuthorizationBuilder()
            .AddPolicy(Policies.Api, p => p.AddAuthenticationSchemes(ApiKeyAuthenticationHandler.SchemeName).RequireAuthenticatedUser().AddRequirements(new ApiAccessRequirement()))
            .AddPolicy(Policies.ApiAdmin, p => p.AddAuthenticationSchemes(ApiKeyAuthenticationHandler.SchemeName).RequireRole(Roles.Admin))
            .AddPolicy(Policies.StaffViewer, p => p.AddAuthenticationSchemes(CookieScheme).RequireAuthenticatedUser().AddRequirements(new StaffAccessRequirement()))
            .AddPolicy(Policies.StaffTriager, p => p.AddAuthenticationSchemes(CookieScheme).RequireAuthenticatedUser().AddRequirements(new StaffTriagerRequirement()));
        return services;
    }

    /// <summary>A small principal for the cookie: subject, name, email and mrSecScan roles only.</summary>
    public static ClaimsPrincipal BuildPrincipal(ClaimsPrincipal external, OidcOptions options)
    {
        ArgumentNullException.ThrowIfNull(external);
        ArgumentNullException.ThrowIfNull(options);
        string? Find(params string[] types) => types.Select(t => external.FindFirst(t)?.Value).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));

        var subject = Find("sub", ClaimTypes.NameIdentifier) ?? "unknown";
        var email = Find("email", ClaimTypes.Email);
        var name = Find("preferred_username", "name", "email", ClaimTypes.Name) ?? subject;
        var claims = new List<Claim> { new("sub", subject), new(ClaimTypes.Name, name) };
        if (email is not null)
        {
            claims.Add(new Claim(ClaimTypes.Email, email));
        }

        var groups = external.FindAll(options.RoleClaimType).Select(c => c.Value)
            .Concat(external.FindAll(AccessClaims.Group).Select(c => c.Value))
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Distinct(StringComparer.Ordinal);
        claims.AddRange(groups.Select(g => new Claim(AccessClaims.Group, g)));

        var already = external.FindAll(ClaimTypes.Role).Select(c => c.Value).Where(Roles.All.Contains);
        var mapped = options.MapRoles(external.FindAll(options.RoleClaimType).Select(c => c.Value)).Concat(already).Distinct(StringComparer.Ordinal);
        claims.AddRange(mapped.Select(r => new Claim(ClaimTypes.Role, r)));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "oidc", ClaimTypes.Name, ClaimTypes.Role));
    }

    /// <summary>Sign-in and sign-out endpoints for the staff area.</summary>
    public static void MapStaffAuthentication(this IEndpointRouteBuilder app)
    {
        app.MapPost("/staff/signout", async (HttpContext context, Microsoft.Extensions.Options.IOptions<OidcOptions> oidc) =>
        {
            await context.SignOutAsync(CookieScheme).ConfigureAwait(false);
            if (oidc.Value.IsConfigured)
            {
                await context.SignOutAsync(OidcScheme, new AuthenticationProperties { RedirectUri = "/" }).ConfigureAwait(false);
                return Results.Empty;
            }

            return Results.Redirect("/");
        }).WithMetadata(new RequireAntiforgeryTokenAttribute());
    }
}
