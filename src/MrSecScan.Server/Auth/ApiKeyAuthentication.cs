using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Auth;

/// <summary>An API key, stored only as its SHA-256 hash. Generate a key, then store sha256(key) in configuration.</summary>
public sealed class ApiKeyEntry
{
    /// <summary>Who or what uses the key; recorded as the actor in the audit trail.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Lower-case hex SHA-256 of the key.</summary>
    public string Sha256 { get; set; } = string.Empty;

    /// <summary>
    /// viewer, triager or admin. Empty means admin, which keeps keys configured before roles existed working; give
    /// CI keys <c>triager</c> (upload and triage) and read-only integrations <c>viewer</c>.
    /// </summary>
    public string? Role { get; set; }
}

public sealed class ServerOptions
{
    public const string Section = "MrSecScan";

    public List<ApiKeyEntry> ApiKeys { get; set; } = [];

    /// <summary>Apply database migrations at start-up.</summary>
    public bool MigrateOnStartup { get; set; } = true;
}

/// <summary>
/// Authenticates requests carrying <c>X-Api-Key</c>: the scheme for the API (CI, CLI, Rider plugin, scripts).
/// People sign in to the staff pages with OIDC instead (<see cref="StaffAuthentication"/>).
/// Keys may come from configuration or from the database. Configuration keys stay valid.
/// </summary>
public sealed class ApiKeyAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IOptionsMonitor<ServerOptions> serverOptions,
    AppDbContext db)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "ApiKey";
    public const string HeaderName = "X-Api-Key";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(HeaderName, out var values) || string.IsNullOrEmpty(values.ToString()))
        {
            return AuthenticateResult.NoResult();
        }

        var presented = SHA256.HashData(Encoding.UTF8.GetBytes(values.ToString()));
        foreach (var entry in serverOptions.CurrentValue.ApiKeys)
        {
            byte[] expected;
            try
            {
                expected = Convert.FromHexString(entry.Sha256);
            }
            catch (FormatException)
            {
                continue;
            }

            if (expected.Length == presented.Length && CryptographicOperations.FixedTimeEquals(presented, expected))
            {
                return Ticket(entry.Name, entry.Role, null);
            }
        }

        var hash = Convert.ToHexStringLower(presented);
        var stored = await db.ApiKeys.AsNoTracking()
            .SingleOrDefaultAsync(k => k.Sha256 == hash && k.RevokedAt == null, Context.RequestAborted)
            .ConfigureAwait(false);
        if (stored is null)
        {
            return AuthenticateResult.Fail("Invalid API key.");
        }

        return Ticket(stored.Name, stored.Role, stored.Id);
    }

    private static AuthenticateResult Ticket(string name, string? role, Guid? id)
    {
        var resolved = string.IsNullOrWhiteSpace(role) ? Roles.Admin : role.Trim().ToLowerInvariant();
        if (!Roles.All.Contains(resolved))
        {
            return AuthenticateResult.Fail($"API key '{name}' has an unknown role.");
        }

        var claims = Roles.Expand(resolved).Select(r => new Claim(ClaimTypes.Role, r)).Prepend(new Claim(ClaimTypes.Name, name)).ToList();
        if (id is { } keyId)
        {
            claims.Add(new Claim(AccessClaims.ApiKeyId, keyId.ToString()));
        }

        var identity = new ClaimsIdentity(claims, SchemeName);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }
}
