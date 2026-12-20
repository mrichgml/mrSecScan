using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using MrSecScan.Core.Model;
using MrSecScan.Core.Sarif;
using MrSecScan.Server.Api;

namespace MrSecScan.Tests;

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class KevRefreshTests : IAsyncLifetime
{
    private readonly TempDirectory _dir = new();
    private readonly ServerFixture _server;

    public KevRefreshTests()
    {
        var kev = _dir.Write("kev.json", """{ "vulnerabilities": [ { "cveID": "CVE-2026-0001" } ] }""");
        _server = new ServerFixture
        {
            Configure = builder => builder.UseSetting("MrSecScan:Kev:SourceFile", kev),
        };
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        await _server.DisposeAsync().ConfigureAwait(false);
        _dir.Dispose();
    }

    [RequiresPostgresFact]
    public async Task Refresh_flags_a_stored_dependency_finding_and_raises_severity()
    {
        using var client = _server.CreateAuthorisedClient();
        var uploaded = await ServerApiTests.UploadAsync(client, DependencySarif());
        var before = Assert.Single(await ServerApiTests.FindingsAsync(client, uploaded.ProjectId));
        Assert.False(before.KnownExploited);
        Assert.Equal("medium", before.Severity);

        var response = await client.PostAsync(new Uri("/api/kev/refresh", UriKind.Relative), null);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await response.Content.ReadFromJsonAsync<KevRefreshDto>();
        Assert.NotNull(result);
        Assert.Null(result.Error);
        Assert.Equal(1, result.Entries);
        Assert.Equal(1, result.Flagged);

        var after = Assert.Single(await ServerApiTests.FindingsAsync(client, uploaded.ProjectId));
        Assert.True(after.KnownExploited);
        Assert.Equal("high", after.Severity);

        var again = await client.PostAsync(new Uri("/api/kev/refresh", UriKind.Relative), null);
        var second = await again.Content.ReadFromJsonAsync<KevRefreshDto>();
        Assert.Equal(0, second!.Flagged);
        var unchanged = Assert.Single(await ServerApiTests.FindingsAsync(client, uploaded.ProjectId));
        Assert.Equal("high", unchanged.Severity);

        var status = await client.GetFromJsonAsync<KevStatusDto>(new Uri("/api/kev", UriKind.Relative));
        Assert.Equal(1, status!.Entries);
    }

    private static string DependencySarif()
    {
        var raw = new RawFinding(
            "osv-scanner",
            "TEST-OFFLINE-1",
            "Newtonsoft.Json 12.0.1: offline fixture.",
            Severity.Medium,
            new SourceLocation("packages.lock.json", 1),
            ["CWE-502"],
            FindingKind.DependencyVulnerability,
            new DependencyDetails("pkg:nuget/Newtonsoft.Json@12.0.1", ["CVE-2026-0001"], 5.0, ["13.0.1"], KnownExploited: false));
        var fingerprint = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(raw.RuleId)));
        var finding = new Finding(raw, fingerprint, new string('b', 64));
        var now = DateTimeOffset.UtcNow;
        return SarifWriter.Write(new ScanResult("/repo", now, now, [new EngineRun("osv-scanner", "2.8.0", [raw], [], TimeSpan.Zero)], [finding]));
    }
}
