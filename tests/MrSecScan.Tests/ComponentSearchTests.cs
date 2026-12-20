using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using MrSecScan.Core.Model;
using MrSecScan.Server.Api;
using MrSecScan.Server.Data;
using MrSecScan.Server.Ingestion;
using MrSecScan.Server.Sbom;

namespace MrSecScan.Tests;

public class PurlQueryTests
{
    [Theory]
    [InlineData("pkg:maven/org.apache.logging.log4j/log4j-core", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "2.14.1", true)]
    [InlineData("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "2.14.1", true)]
    [InlineData("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0", "2.14.0", false)]
    [InlineData("pkg:maven/org.apache.logging.log4j", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "2.14.1", true)]
    [InlineData("pkg:maven/org.apache.logging.log4j/log4j-core", "pkg:maven/org.apache.logging.log4j/log4j-core-extra@1.0", "1.0", false)]
    [InlineData("pkg:npm/@angular/core", "pkg:npm/@angular/core@12.3.1", "12.3.1", true)]
    [InlineData("pkg:npm/@angular/core@12.3.1", "pkg:npm/@angular/core@12.3.1", "12.3.1", true)]
    [InlineData("pkg:maven/g/log4j-core@>=2.0.0,<2.15.0", "pkg:maven/g/log4j-core@2.14.1", "2.14.1", true)]
    [InlineData("pkg:maven/g/log4j-core@>=2.0.0,<2.15.0", "pkg:maven/g/log4j-core@2.15.0", "2.15.0", false)]
    [InlineData("pkg:maven/g/log4j-core@[2.14.0,2.15.0)", "pkg:maven/g/log4j-core@2.14.1", "2.14.1", true)]
    [InlineData("pkg:maven/g/log4j-core@[2.14.0,2.15.0)", "pkg:maven/g/log4j-core@2.15.0", "2.15.0", false)]
    [InlineData("pkg:nuget/Newtonsoft.Json@>=13.0.0", "pkg:nuget/Newtonsoft.Json@13.0.3", null, true)]
    public void MatchesPrefixesExactVersionsAndRanges(string query, string purl, string? version, bool expected)
    {
        Assert.True(PurlQuery.TryParse(query, out var parsed, out var error), error);
        Assert.Equal(expected, parsed!.Matches(purl, version));
    }

    [Theory]
    [InlineData(null, "purl is required.")]
    [InlineData("log4j", "starting with pkg:")]
    [InlineData("pkg:maven/g/a@>=", "Version range")]
    [InlineData("pkg:maven/g/a@[1.0]", "interval")]
    public void RejectsQueriesItCannotSearch(string? query, string expected)
    {
        Assert.False(PurlQuery.TryParse(query, out _, out var error));
        Assert.Contains(expected, error, StringComparison.Ordinal);
    }

    [Fact]
    public void OrdersNumericVersionsAndPutsAPreReleaseFirst()
    {
        Assert.True(VersionOrder.Compare("2.14.1", "2.15.0") < 0);
        Assert.True(VersionOrder.Compare("2.9.0", "2.14.0") < 0);
        Assert.True(VersionOrder.Compare("2.14.1-rc1", "2.14.1") < 0);
        Assert.Equal(0, VersionOrder.Compare("1.0", "1.0.0"));
    }
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class ComponentSearchApiTests : IAsyncLifetime
{
    private readonly ServerFixture _server = new();

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync() => await _server.DisposeAsync().ConfigureAwait(false);

    [RequiresPostgresFact]
    public async Task DefaultBranchSbomIsSearchableByPrefixAndVersionRange()
    {
        using var client = _server.CreateAuthorisedClient();
        await UploadAsync(client, "shop", "main", Sbom(
            ("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "org.apache.logging.log4j", "log4j-core", "2.14.1"),
            ("pkg:nuget/Newtonsoft.Json@13.0.3", null, "Newtonsoft.Json", "13.0.3")));
        await UploadAsync(client, "ledger", "main", Sbom(
            ("pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1", "org.apache.logging.log4j", "log4j-core", "2.17.1")));

        var exact = await SearchAsync(client, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
        var hit = Assert.Single(exact);
        Assert.Equal("shop", hit.Project);
        Assert.Equal("org.apache.logging.log4j:log4j-core", hit.Name);
        Assert.Equal("Apache-2.0", hit.Licence);

        var prefix = await SearchAsync(client, "pkg:maven/org.apache.logging.log4j/");
        Assert.Equal(["ledger", "shop"], prefix.Select(m => m.Project));

        var range = await SearchAsync(client, "pkg:maven/org.apache.logging.log4j/log4j-core@>=2.0.0,<2.15.0");
        Assert.Equal("shop", Assert.Single(range).Project);

        Assert.Empty(await SearchAsync(client, "pkg:npm/lodash"));
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync(new Uri("/api/components", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync(new Uri("/api/components?purl=log4j", UriKind.Relative))).StatusCode);
    }

    [RequiresPostgresFact]
    public async Task OnlyTheLatestDefaultBranchSbomIsKept()
    {
        using var client = _server.CreateAuthorisedClient();
        await UploadAsync(client, "shop", "main", Sbom(("pkg:maven/g/old@1.0.0", "g", "old", "1.0.0")));
        await UploadAsync(client, "shop", "feature", Sbom(("pkg:maven/g/branch@1.0.0", "g", "branch", "1.0.0")));
        Assert.Empty(await SearchAsync(client, "pkg:maven/g/branch"));
        Assert.Single(await SearchAsync(client, "pkg:maven/g/old@1.0.0"));

        await UploadAsync(client, "shop", "main", Sbom(("pkg:maven/g/new@2.0.0", "g", "new", "2.0.0")));
        Assert.Empty(await SearchAsync(client, "pkg:maven/g/old"));
        Assert.Single(await SearchAsync(client, "pkg:maven/g/new@2.0.0"));

        // A later default-branch scan with no SBOM leaves the last inventory in place.
        var bare = await client.PostAsJsonAsync("/api/scans", new UploadScanRequest("shop", "main", "def", ServerApiTests.Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)), null));
        Assert.Equal(HttpStatusCode.Created, bare.StatusCode);
        Assert.Single(await SearchAsync(client, "pkg:maven/g/new"));
    }

    [RequiresPostgresFact]
    public async Task BackfillIndexesADefaultBranchSbomThatHasNoComponentRows()
    {
        using var client = _server.CreateAuthorisedClient();
        var summary = await UploadAsync(client, "shop", "main", Sbom(("pkg:nuget/Newtonsoft.Json@13.0.3", null, "Newtonsoft.Json", "13.0.3")));

        await using (var scope = _server.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            db.SbomComponents.RemoveRange(db.SbomComponents);
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
            await scope.ServiceProvider.GetRequiredService<ComponentInventoryService>().BackfillAsync(TestContext.Current.CancellationToken);
        }

        var hit = Assert.Single(await SearchAsync(client, "pkg:nuget/Newtonsoft.Json"));
        Assert.Equal(summary.ProjectId, hit.ProjectId);
        Assert.Equal("13.0.3", hit.Version);
    }

    private static async Task<IngestionSummary> UploadAsync(HttpClient client, string project, string branch, string sbom)
    {
        var response = await client.PostAsJsonAsync(
            "/api/scans",
            new UploadScanRequest(project, branch, "abc123", ServerApiTests.Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)), sbom));
        Assert.True(response.StatusCode == HttpStatusCode.Created, await response.Content.ReadAsStringAsync());
        return (await response.Content.ReadFromJsonAsync<IngestionSummary>())!;
    }

    private static async Task<List<ComponentUseDto>> SearchAsync(HttpClient client, string purl) =>
        (await client.GetFromJsonAsync<List<ComponentUseDto>>("/api/components?purl=" + Uri.EscapeDataString(purl)))!;

    private static string Sbom(params (string Purl, string? Group, string Name, string Version)[] components)
    {
        var list = string.Join(",", components.Select(c =>
        {
            var group = c.Group is null ? "" : $"\"group\":\"{c.Group}\",";
            return "{\"type\":\"library\"," + group + "\"name\":\"" + c.Name + "\",\"version\":\"" + c.Version + "\",\"purl\":\"" + c.Purl + "\",\"licenses\":[{\"license\":{\"id\":\"Apache-2.0\"}}]}";
        }));
        return "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[" + list + "]}";
    }
}
