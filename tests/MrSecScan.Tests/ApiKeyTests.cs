using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MrSecScan.Server.Api;
using MrSecScan.Server.Data;

namespace MrSecScan.Tests;

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class ApiKeyTests : IAsyncLifetime
{
    private const string ViewerKey = "viewer-key-0123456789";
    private const string TriagerKey = "triager-key-0123456789";

    private readonly ServerFixture _server = new()
    {
        Configure = builder =>
        {
            builder.UseSetting("MrSecScan:ApiKeys:1:Name", "dashboard");
            builder.UseSetting("MrSecScan:ApiKeys:1:Sha256", Sha(ViewerKey));
            builder.UseSetting("MrSecScan:ApiKeys:1:Role", "viewer");
            builder.UseSetting("MrSecScan:ApiKeys:2:Name", "ci");
            builder.UseSetting("MrSecScan:ApiKeys:2:Sha256", Sha(TriagerKey));
            builder.UseSetting("MrSecScan:ApiKeys:2:Role", "triager");
        },
    };

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync() => await _server.DisposeAsync().ConfigureAwait(false);

    [RequiresPostgresFact]
    public async Task Only_an_admin_can_create_list_and_revoke_keys()
    {
        using var viewer = Client(ViewerKey);
        using var triager = Client(TriagerKey);
        using var admin = _server.CreateAuthorisedClient();

        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.GetAsync(new Uri("/api/api-keys", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await triager.GetAsync(new Uri("/api/api-keys", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsJsonAsync("/api/api-keys", new CreateApiKeyRequest("nope", "viewer"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await triager.PostAsJsonAsync("/api/api-keys", new CreateApiKeyRequest("nope", "viewer"))).StatusCode);

        var created = await CreateAsync(admin, "rider", "viewer");
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync(new Uri("/api/api-keys", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.PostAsync(new Uri($"/api/api-keys/{created.Id}/revoke", UriKind.Relative), null)).StatusCode);

        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsync(new Uri($"/api/api-keys/{created.Id}/revoke", UriKind.Relative), null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await triager.PostAsync(new Uri($"/api/api-keys/{created.Id}/revoke", UriKind.Relative), null)).StatusCode);
    }

    [RequiresPostgresFact]
    public async Task A_created_key_works_until_it_is_revoked_and_config_keys_keep_working()
    {
        using var admin = _server.CreateAuthorisedClient();
        var created = await CreateAsync(admin, "dashboard-db", "viewer");

        using var issued = Client(created.Key);
        Assert.Equal(HttpStatusCode.OK, (await issued.GetAsync(new Uri("/api/projects", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await issued.PostAsJsonAsync("/api/projects", new { name = "nope" })).StatusCode);

        var listed = await admin.GetFromJsonAsync<List<ApiKeyDto>>("/api/api-keys");
        var row = Assert.Single(listed!);
        Assert.Equal(created.Id, row.Id);
        Assert.Equal("dashboard-db", row.Name);
        Assert.Equal("viewer", row.Role);
        Assert.Null(row.RevokedAt);

        var listJson = await admin.GetStringAsync(new Uri("/api/api-keys", UriKind.Relative));
        Assert.DoesNotContain(created.Key, listJson, StringComparison.Ordinal);
        Assert.DoesNotContain(Sha(created.Key), listJson, StringComparison.OrdinalIgnoreCase);

        var revoked = await admin.PostAsync(new Uri($"/api/api-keys/{created.Id}/revoke", UriKind.Relative), null);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        var revokedDto = await revoked.Content.ReadFromJsonAsync<ApiKeyDto>();
        Assert.NotNull(revokedDto!.RevokedAt);

        Assert.Equal(HttpStatusCode.Unauthorized, (await issued.GetAsync(new Uri("/api/projects", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync(new Uri("/api/projects", UriKind.Relative))).StatusCode);

        var after = Assert.Single((await admin.GetFromJsonAsync<List<ApiKeyDto>>("/api/api-keys"))!);
        Assert.NotNull(after.RevokedAt);
    }

    [RequiresPostgresFact]
    public async Task The_database_stores_only_the_hash()
    {
        using var admin = _server.CreateAuthorisedClient();
        var created = await CreateAsync(admin, "hash-check", "triager");

        await using var scope = _server.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var stored = await db.ApiKeys.SingleAsync(TestContext.Current.CancellationToken);
        Assert.Equal(Sha(created.Key), stored.Sha256);
        Assert.Equal(64, stored.Sha256.Length);
        Assert.DoesNotContain(created.Key, stored.Sha256, StringComparison.Ordinal);
        Assert.Equal("triager", stored.Role);
        Assert.Null(stored.RevokedAt);

        var createJson = System.Text.Json.JsonSerializer.Serialize(created);
        Assert.Contains(created.Key, createJson, StringComparison.Ordinal);
    }

    private HttpClient Client(string key)
    {
        var client = _server.CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", key);
        return client;
    }

    private static async Task<CreatedApiKeyDto> CreateAsync(HttpClient admin, string name, string role)
    {
        var response = await admin.PostAsJsonAsync("/api/api-keys", new CreateApiKeyRequest(name, role));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var created = await response.Content.ReadFromJsonAsync<CreatedApiKeyDto>();
        Assert.NotNull(created);
        Assert.Equal(64, created.Key.Length);
        return created;
    }

    private static string Sha(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
