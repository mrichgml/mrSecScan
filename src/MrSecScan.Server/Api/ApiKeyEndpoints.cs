using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Auth;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Api;

public sealed record CreateApiKeyRequest(string Name, string? Role);

public sealed record ApiKeyDto(Guid Id, string Name, string Role, DateTimeOffset CreatedAt, string CreatedBy, DateTimeOffset? RevokedAt);

/// <param name="Key">The plaintext key. Returned only in the create response.</param>
public sealed record CreatedApiKeyDto(Guid Id, string Name, string Role, DateTimeOffset CreatedAt, string CreatedBy, string Key);

public static class ApiKeyEndpoints
{
    public static void MapApiKeys(this IEndpointRouteBuilder app)
    {
        var keys = app.MapGroup("/api/api-keys").RequireAuthorization(Policies.ApiAdmin);

        keys.MapGet("/", async (AppDbContext db, CancellationToken ct) =>
            await db.ApiKeys.OrderBy(k => k.CreatedAt).ThenBy(k => k.Name)
                .Select(k => new ApiKeyDto(k.Id, k.Name, k.Role, k.CreatedAt, k.CreatedBy, k.RevokedAt))
                .ToListAsync(ct).ConfigureAwait(false));

        keys.MapPost("/", async (CreateApiKeyRequest request, AppDbContext db, ClaimsPrincipal user, TimeProvider clock, CancellationToken ct) =>
        {
            var name = request.Name?.Trim() ?? string.Empty;
            if (name.Length is 0 or > 200)
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["name"] = ["Name is required (max 200 characters)."] });
            }

            var role = string.IsNullOrWhiteSpace(request.Role) ? Roles.Viewer : request.Role.Trim().ToLowerInvariant();
            if (!Roles.All.Contains(role))
            {
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["role"] = ["Role must be viewer, triager or admin."] });
            }

            var plaintext = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            var stored = new StoredApiKey
            {
                Name = name,
                Sha256 = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(plaintext))),
                Role = role,
                CreatedAt = clock.GetUtcNow(),
                CreatedBy = user.Identity?.Name ?? "unknown",
            };
            db.ApiKeys.Add(stored);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return Results.Created($"/api/api-keys/{stored.Id}", new CreatedApiKeyDto(stored.Id, stored.Name, stored.Role, stored.CreatedAt, stored.CreatedBy, plaintext));
        });

        keys.MapPost("/{id:guid}/revoke", async (Guid id, AppDbContext db, TimeProvider clock, CancellationToken ct) =>
        {
            var stored = await db.ApiKeys.FindAsync([id], ct).ConfigureAwait(false);
            if (stored is null)
            {
                return Results.NotFound();
            }

            stored.RevokedAt ??= clock.GetUtcNow();
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return Results.Ok(new ApiKeyDto(stored.Id, stored.Name, stored.Role, stored.CreatedAt, stored.CreatedBy, stored.RevokedAt));
        });
    }
}
