using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using MrSecScan.Core.Model;
using MrSecScan.Server.Api;
using MrSecScan.Server.Disclosure;
using MrSecScan.Server.Regulatory;
using MrSecScan.Server.Reports;

namespace MrSecScan.Tests;

public sealed class NoticeAndCsvTests
{
    private const string Sbom = """
        {
          "bomFormat": "CycloneDX", "specVersion": "1.6",
          "components": [
            { "type": "library", "group": "org.apache.logging.log4j", "name": "log4j-core", "version": "2.24.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.24.1", "licenses": [ { "license": { "id": "Apache-2.0" } } ] },
            { "type": "library", "name": "Newtonsoft.Json", "version": "13.0.3", "purl": "pkg:nuget/Newtonsoft.Json@13.0.3", "licenses": [ { "license": { "id": "MIT" } } ] },
            { "type": "library", "name": "dual", "version": "1.0", "licenses": [ { "expression": "MIT OR Apache-2.0" } ] },
            { "type": "library", "name": "mystery", "version": "0.1" },
            { "type": "library", "name": "xunit", "version": "2.9.3", "scope": "excluded", "licenses": [ { "license": { "id": "Apache-2.0" } } ] }
          ]
        }
        """;

    [Fact]
    public void NoticeGroupsShippedComponentsByLicence()
    {
        var notice = NoticeWriter.Write("Example Shop", Sbom, new DateTimeOffset(2027, 3, 1, 0, 0, 0, TimeSpan.Zero));

        Assert.Contains("4 components.", notice, StringComparison.Ordinal);
        Assert.Contains("Apache-2.0\n====", notice, StringComparison.Ordinal);
        Assert.Contains("- org.apache.logging.log4j:log4j-core 2.24.1  (pkg:maven/org.apache.logging.log4j/log4j-core@2.24.1)", notice, StringComparison.Ordinal);
        Assert.Contains("MIT OR Apache-2.0", notice, StringComparison.Ordinal);
        Assert.DoesNotContain("xunit", notice, StringComparison.Ordinal);
        Assert.True(notice.IndexOf("Licence not identified", StringComparison.Ordinal) > notice.IndexOf("MIT\n", StringComparison.Ordinal),
            "unknown licences come last");
        Assert.Contains("- mystery 0.1", notice, StringComparison.Ordinal);
    }

    [Fact]
    public void CsvEscapesQuotesAndDefusesFormulas()
    {
        var csv = EvidencePackService.Csv(["a", "b", "c"], [["=HYPERLINK(\"x\")", "plain, with comma", null]]);
        Assert.Equal("a,b,c\r\n\"'=HYPERLINK(\"\"x\"\")\",\"plain, with comma\",\r\n", csv);
    }

    [Fact]
    public void PercentileUsesNearestRank()
    {
        double[] days = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        Assert.Equal(5, MetricsService.Percentile(days, 0.5));
        Assert.Equal(9, MetricsService.Percentile(days, 0.9));
        Assert.Null(MetricsService.Percentile([], 0.5));
    }
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class ComplianceReportTests : IAsyncLifetime
{
    private static readonly DateTimeOffset Start = new(2027, 3, 1, 9, 0, 0, TimeSpan.Zero);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly TestClock _clock = new(Start);
    private readonly ServerFixture _server;

    public ComplianceReportTests()
    {
        _server = new ServerFixture
        {
            Configure = builder =>
            {
                builder.UseSetting("MrSecScan:YouTrack:SyncIntervalMinutes", "0");
                builder.UseSetting("MrSecScan:RiskExpiry:CheckIntervalMinutes", "0");
                builder.UseSetting("MrSecScan:ReportingClock:CheckIntervalMinutes", "0");
                builder.ConfigureTestServices(services => services.AddSingleton<TimeProvider>(_clock));
            },
        };
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync() => await _server.DisposeAsync().ConfigureAwait(false);

    [RequiresPostgresFact]
    public async Task MetricsMeasureTimeToFixAgainstTargets()
    {
        var api = _server.CreateAuthorisedClient();
        var first = await UploadAsync(api, ServerApiTests.Sarif(
            ("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.Critical),
            ("cppcheck", "bufferOverflow", "src/b.cpp", 20, Severity.High),
            ("cppcheck", "uninitvar", "src/c.cpp", 30, Severity.Medium)));

        _clock.Now = Start.AddDays(3);
        await UploadAsync(api, ServerApiTests.Sarif(
            ("cppcheck", "bufferOverflow", "src/b.cpp", 20, Severity.High),
            ("cppcheck", "uninitvar", "src/c.cpp", 30, Severity.Medium)));

        _clock.Now = Start.AddDays(40);
        await UploadAsync(api, ServerApiTests.Sarif(("cppcheck", "uninitvar", "src/c.cpp", 30, Severity.Medium)));

        _clock.Now = Start.AddDays(100);
        var metrics = (await api.GetFromJsonAsync<ProjectMetrics>(new Uri($"/api/projects/{first.ProjectId}/metrics?days=365", UriKind.Relative), Json))!;
        var critical = metrics.Fixed.Single(f => f.Severity == "critical");
        Assert.Equal((1, 3.0, 1), (critical.Count, critical.MedianDays!.Value, critical.WithinTarget));
        var high = metrics.Fixed.Single(f => f.Severity == "high");
        Assert.Equal((1, 40.0, 0), (high.Count, high.MedianDays!.Value, high.WithinTarget));
        var medium = metrics.Open.Single(o => o.Severity == "medium");
        Assert.Equal((1, 1, 100.0), (medium.Open, medium.OverTarget, medium.OldestDays!.Value));
        Assert.Equal(3, metrics.NewInWindow);

        // A narrow window leaves the old fixes out.
        var recent = (await api.GetFromJsonAsync<ProjectMetrics>(new Uri($"/api/projects/{first.ProjectId}/metrics?days=30", UriKind.Relative), Json))!;
        Assert.All(recent.Fixed, f => Assert.Equal(0, f.Count));
    }

    [RequiresPostgresFact]
    public async Task EvidencePackHoldsEverythingWithChecksums()
    {
        var api = _server.CreateAuthorisedClient();
        var sbom = """{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"Newtonsoft.Json","version":"13.0.3","purl":"pkg:nuget/Newtonsoft.Json@13.0.3","licenses":[{"license":{"id":"MIT"}}]}]}""";
        var upload = await api.PostAsJsonAsync(new Uri("/api/scans", UriKind.Relative), new UploadScanRequest("demo", "main", "abc123",
            ServerApiTests.Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)), sbom));
        upload.EnsureSuccessStatusCode();
        var projectId = (await upload.Content.ReadFromJsonAsync<IngestionSummaryProbe>(Json))!.ProjectId;

        var finding = (await ServerApiTests.FindingsAsync(api, projectId)).Single();
        (await api.PostAsJsonAsync(new Uri($"/api/findings/{finding.Id}/triage", UriKind.Relative), new { state = "confirmed", reason = "=cmd|' /C calc'!A0" })).EnsureSuccessStatusCode();

        using (var scope = _server.Services.CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<ReportService>().SubmitAsync(new NewReport("XSS in search", "Reflected XSS through the q parameter on the search page.",
                "demo", null, "medium", false, "Private Person", "private@example.org", "P. Person"), default);
        }

        var reportId = (await api.GetFromJsonAsync<List<ReportSummaryDto>>(new Uri("/api/reports", UriKind.Relative), Json))!.Single().Id;
        (await api.PostAsJsonAsync(new Uri($"/api/reports/{reportId}", UriKind.Relative), new ReportUpdateRequest(null, null, null, projectId))).EnsureSuccessStatusCode();
        (await api.PostAsJsonAsync(new Uri("/api/regulatory-cases", UriKind.Relative),
            new { kind = CaseKinds.ActivelyExploitedVulnerability, title = "RCE", productName = "demo", projectId })).EnsureSuccessStatusCode();

        var response = await api.GetAsync(new Uri($"/api/projects/{projectId}/evidence-pack", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/zip", response.Content.Headers.ContentType!.MediaType);
        Assert.Equal("mrsecscan-evidence-demo-20270301.zip", response.Content.Headers.ContentDisposition!.FileNameStar ?? response.Content.Headers.ContentDisposition.FileName);

        using var zip = new ZipArchive(await response.Content.ReadAsStreamAsync(), ZipArchiveMode.Read);
        var entries = zip.Entries.ToDictionary(e => e.FullName, Read);
        foreach (var name in new[] { "README.md", "manifest.json", "sbom/sbom.cdx.json", "sbom/NOTICE.txt", "vex/vex.cdx.json", "vex/vex.csaf.json",
            "scan/latest.sarif", "findings/findings.json", "findings/findings.csv", "findings/triage-history.csv", "metrics/metrics.json",
            "regulatory/cases.json", "disclosure/reports.json" })
        {
            Assert.True(entries.ContainsKey(name), $"{name} missing");
        }

        Assert.Contains("- Newtonsoft.Json 13.0.3", entries["sbom/NOTICE.txt"], StringComparison.Ordinal);
        Assert.Contains("introduced_commit", entries["findings/findings.csv"], StringComparison.Ordinal);
        Assert.Contains("fixed_commit", entries["findings/findings.csv"], StringComparison.Ordinal);
        Assert.Contains("abc123", entries["findings/findings.csv"], StringComparison.Ordinal);
        Assert.Contains("\"introducedCommit\": \"abc123\"", entries["findings/findings.json"], StringComparison.Ordinal);
        Assert.Contains("'=cmd", entries["findings/triage-history.csv"], StringComparison.Ordinal);
        Assert.Contains("\"title\": \"RCE\"", entries["regulatory/cases.json"], StringComparison.Ordinal);
        Assert.Contains("P. Person", entries["disclosure/reports.json"], StringComparison.Ordinal);
        Assert.DoesNotContain("private@example.org", entries["disclosure/reports.json"], StringComparison.Ordinal);
        Assert.DoesNotContain("Private Person", entries["disclosure/reports.json"], StringComparison.Ordinal);

        using var manifest = JsonDocument.Parse(entries["manifest.json"]);
        Assert.Equal("abc123", manifest.RootElement.GetProperty("commit").GetString());
        var listed = manifest.RootElement.GetProperty("files").EnumerateArray().ToList();
        Assert.Equal(entries.Count - 1, listed.Count);
        foreach (var file in listed)
        {
            var bytes = System.Text.Encoding.UTF8.GetBytes(entries[file.GetProperty("path").GetString()!]);
            Assert.Equal(file.GetProperty("sha256").GetString(), Convert.ToHexStringLower(SHA256.HashData(bytes)));
        }

        var notice = await api.GetStringAsync(new Uri($"/api/projects/{projectId}/notice", UriKind.Relative));
        Assert.Contains("MIT", notice, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.NotFound, (await api.GetAsync(new Uri($"/api/projects/{Guid.NewGuid()}/evidence-pack", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _server.CreateClient().GetAsync(new Uri($"/api/projects/{projectId}/evidence-pack", UriKind.Relative))).StatusCode);
    }

    private static async Task<IngestionSummaryProbe> UploadAsync(HttpClient api, string sarif)
    {
        var response = await api.PostAsJsonAsync(new Uri("/api/scans", UriKind.Relative), new UploadScanRequest("demo", "main", "abc123", sarif, null));
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<IngestionSummaryProbe>(Json))!;
    }

    private static string Read(ZipArchiveEntry entry)
    {
        using var reader = new StreamReader(entry.Open());
        return reader.ReadToEnd();
    }

    private sealed record IngestionSummaryProbe(Guid ProjectId);
}
