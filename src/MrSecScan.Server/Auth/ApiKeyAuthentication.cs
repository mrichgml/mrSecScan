using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace MrSecScan.Server.Auth;

/// <summary>An API key, stored only as its SHA-256 hash. Generate a key, then store sha256(key) in configuration.</summary>
public sealed class ApiKeyEntry
{
    /// <summary>Who or what uses the key; recorded as the actor in the audit trail.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Lower-case hex SHA-256 of the key.</summary>
    public string Sha256 { get; set; } = string.Empty;
}

public sealed class ServerOptions
{
    public const string Section = "MrSecScan";

    public List<ApiKeyEntry> ApiKeys { get; set; } = [];

    /// <summary>Apply database migrations at start-up.</summary>
    public bool MigrateOnStartup { get; set; } = true;
}

/// <summary>
/// Authenticates requests carrying <c>X-Api-Key</c>. Interim scheme for CI and the CLI;
/// OIDC for people is planned (see STATUS.md).
/// </summary>
public sealed class ApiKeyAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IOptionsMonitor<ServerOptions> serverOptions)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "ApiKey";
    public const string HeaderName = "X-Api-Key";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(HeaderName, out var values) || string.IsNullOrEmpty(values.ToString()))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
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

            if (CryptographicOperations.FixedTimeEquals(presented, expected))
            {
                var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, entry.Name)], SchemeName);
                return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName)));
            }
        }

        return Task.FromResult(AuthenticateResult.Fail("Invalid API key."));
    }
}
