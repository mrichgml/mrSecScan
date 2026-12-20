using System.Net;
using System.Net.Http.Json;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using MrSecScan.Cli;
using MrSecScan.Core.Model;
using MrSecScan.Core.Sarif;
using MrSecScan.Core.Sbom;
using MrSecScan.Server.Api;
using MrSecScan.Server.Ingestion;
using Npgsql;

namespace MrSecScan.Tests;

/// <summary>
/// A fact that needs PostgreSQL. Runs when MRSECSCAN_TEST_POSTGRES holds a connection string for a role that can create
/// databases (CI sets it), and is skipped otherwise.
/// </summary>
internal sealed class RequiresPostgresFactAttribute : FactAttribute
{
    public RequiresPostgresFactAttribute(
        [CallerFilePath] string? sourceFilePath = null,
        [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        if (string.IsNullOrEmpty(ServerFixture.BaseConnectionString))
        {
            Skip = "Needs PostgreSQL; set MRSECSCAN_TEST_POSTGRES (e.g. Host=localhost;Username=mrsecscan;Password=mrsecscan).";
        }
    }
}

/// <summary>
/// Hosts the server against a fresh database that is dropped afterwards. Any public server type works as the
/// factory's marker; <c>Program</c> is ambiguous because the CLI also has one.
/// </summary>
public sealed class ServerFixture : WebApplicationFactory<ScanIngestionService>
{
    public const string ApiKey = "test-key-0123456789";

    public static string? BaseConnectionString => Environment.GetEnvironmentVariable("MRSECSCAN_TEST_POSTGRES");

    private readonly string _database = "mrsecscan_test_" + Guid.NewGuid().ToString("N")[..12];

    private string ConnectionString => new NpgsqlConnectionStringBuilder(BaseConnectionString) { Database = _database }.ConnectionString;

    /// <summary>Extra host configuration for a test (settings, replaced services).</summary>
    public Action<IWebHostBuilder>? Configure { get; init; }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        Configure?.Invoke(builder);
        builder.UseEnvironment("Testing");
        builder.UseSetting("ConnectionStrings:Default", ConnectionString);
        builder.UseSetting("MrSecScan:Kev:RefreshIntervalHours", "0");
        builder.UseSetting("MrSecScan:ApiKeys:0:Name", "ci-bot");
        builder.UseSetting("MrSecScan:ApiKeys:0:Sha256", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(ApiKey))));
    }

    public HttpClient CreateAuthorisedClient()
    {
        var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        return client;
    }

    public override async ValueTask DisposeAsync()
    {
        await base.DisposeAsync().ConfigureAwait(false);
        if (string.IsNullOrEmpty(BaseConnectionString))
        {
            return;
        }

        NpgsqlConnection.ClearAllPools();
        await using var connection = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(BaseConnectionString) { Database = "postgres" }.ConnectionString);
        await connection.OpenAsync().ConfigureAwait(false);
        await using var command = new NpgsqlCommand($"DROP DATABASE IF EXISTS \"{_database}\" WITH (FORCE)", connection);
        await command.ExecuteNonQueryAsync().ConfigureAwait(false);
    }
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class ServerApiTests : IAsyncLifetime
{
    private readonly ServerFixture _server = new();

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync() => await _server.DisposeAsync().ConfigureAwait(false);

    internal static string Sarif(params (string Engine, string Rule, string Path, int Line, Severity Severity)[] items)
    {
        var raws = items.Select(i => new RawFinding(i.Engine, i.Rule, $"{i.Rule} in {i.Path}", i.Severity, new SourceLocation(i.Path, i.Line, null, null), ["CWE-476"])).ToList();
        var findings = raws.Select(r => new Finding(r, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(r.RuleId + r.Location.Path))), new string('b', 64))).ToList();
        var engines = items.Select(i => i.Engine).Append("cppcheck").Distinct()
            .Select(e => new EngineRun(e, "1.0", raws.Where(r => r.Engine == e).ToList(), [], TimeSpan.Zero)).ToList();
        var now = DateTimeOffset.UtcNow;
        return SarifWriter.Write(new ScanResult("/repo", now, now, engines, findings));
    }

    internal static async Task<IngestionSummary> UploadAsync(HttpClient client, string sarif, string branch = "main")
    {
        var response = await client.PostAsJsonAsync("/api/scans", new UploadScanRequest("demo", branch, "abc123", sarif, null));
        Assert.True(response.StatusCode == HttpStatusCode.Created, await response.Content.ReadAsStringAsync());
        return (await response.Content.ReadFromJsonAsync<IngestionSummary>())!;
    }

    internal static async Task<List<FindingDto>> FindingsAsync(HttpClient client, Guid projectId, string query = "") =>
        (await client.GetFromJsonAsync<List<FindingDto>>($"/api/projects/{projectId}/findings{query}"))!;

    [RequiresPostgresFact]
    public async Task Requests_without_a_valid_key_are_rejected()
    {
        using var anonymous = _server.CreateClient();
        Assert.Equal(HttpStatusCode.OK, (await anonymous.GetAsync(new Uri("/health", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await anonymous.GetAsync(new Uri("/health/live", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync(new Uri("/api/projects", UriKind.Relative))).StatusCode);

        anonymous.DefaultRequestHeaders.Add("X-Api-Key", "wrong");
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync(new Uri("/api/projects", UriKind.Relative))).StatusCode);
    }

    [RequiresPostgresFact]
    public async Task Default_branch_scans_track_new_fixed_and_reopened_findings()
    {
        using var client = _server.CreateAuthorisedClient();
        var a = ("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High);
        var b = ("cppcheck", "arrayIndexOutOfBounds", "src/b.cpp", 20, Severity.Critical);

        var first = await UploadAsync(client, Sarif(a, b));
        Assert.Equal((2, 2, 0, 0), (first.Total, first.New, first.Fixed, first.Reopened));
        Assert.Equal(1, first.OpenBySeverity["critical"]);

        var second = await UploadAsync(client, Sarif(a));
        Assert.Equal((1, 0, 1, 0), (second.Total, second.New, second.Fixed, second.Reopened));
        var findings = await FindingsAsync(client, first.ProjectId);
        Assert.Equal("fixed", findings.Single(f => f.RuleId == "arrayIndexOutOfBounds").State);
        Assert.Single(await FindingsAsync(client, first.ProjectId, "?state=open"));

        var third = await UploadAsync(client, Sarif(a, b));
        Assert.Equal((0, 1), (third.New, third.Reopened));
        var reopened = (await FindingsAsync(client, first.ProjectId)).Single(f => f.RuleId == "arrayIndexOutOfBounds");
        Assert.Equal("reopened", reopened.State);
        Assert.Equal("abc123", reopened.IntroducedCommit);
        Assert.Null(reopened.FixedCommit);

        var history = (await client.GetFromJsonAsync<List<TriageEventDto>>($"/api/findings/{reopened.Id}/history"))!;
        Assert.Equal(["new", "fixed", "reopened"], history.Select(h => h.ToState));
        Assert.All(history, h => Assert.Equal("mrsecscan", h.Actor));

        var scans = await client.GetFromJsonAsync<List<ScanDto>>($"/api/projects/{first.ProjectId}/scans");
        Assert.Equal(3, scans!.Count);
        var sarif = await client.GetStringAsync(new Uri($"/api/scans/{first.ScanId}/sarif", UriKind.Relative));
        Assert.Contains("nullPointer", sarif, StringComparison.Ordinal);
    }

    [RequiresPostgresFact]
    public async Task Concurrent_uploads_create_one_new_project()
    {
        using var client = _server.CreateAuthorisedClient();
        // Distinct paths so the uploads race on project creation, not on the finding fingerprint index.
        var responses = await Task.WhenAll(Enumerable.Range(0, 8).Select(i =>
            client.PostAsJsonAsync("/api/scans", new UploadScanRequest(
                "parallel-new",
                "feature",
                $"c{i}",
                Sarif(("cppcheck", "nullPointer", $"src/a{i}.cpp", 10, Severity.High)),
                null))));

        var summaries = new List<IngestionSummary>();
        foreach (var response in responses)
        {
            Assert.True(response.StatusCode == HttpStatusCode.Created, await response.Content.ReadAsStringAsync());
            summaries.Add((await response.Content.ReadFromJsonAsync<IngestionSummary>())!);
        }

        var projectId = Assert.Single(summaries.Select(s => s.ProjectId).Distinct());
        var projects = (await client.GetFromJsonAsync<List<ProjectDto>>("/api/projects"))!;
        Assert.Equal("parallel-new", Assert.Single(projects).Name);
        var scans = (await client.GetFromJsonAsync<List<ScanDto>>($"/api/projects/{projectId}/scans"))!;
        Assert.Equal(8, scans.Count);
    }

    [RequiresPostgresFact]
    public async Task Scan_list_pages_with_skip_and_take()
    {
        using var client = _server.CreateAuthorisedClient();
        IngestionSummary? last = null;
        for (var i = 0; i < 3; i++)
        {
            var response = await client.PostAsJsonAsync("/api/scans", new UploadScanRequest(
                "paged", "feature", $"c{i}", Sarif(("cppcheck", "nullPointer", $"src/p{i}.cpp", 10, Severity.High)), null));
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            last = await response.Content.ReadFromJsonAsync<IngestionSummary>();
        }

        var all = (await client.GetFromJsonAsync<List<ScanDto>>($"/api/projects/{last!.ProjectId}/scans"))!;
        Assert.Equal(["c2", "c1", "c0"], all.Select(s => s.Commit));

        var page = (await client.GetFromJsonAsync<List<ScanDto>>($"/api/projects/{last.ProjectId}/scans?skip=1&take=1"))!;
        Assert.Equal("c1", Assert.Single(page).Commit);

        var rest = (await client.GetFromJsonAsync<List<ScanDto>>($"/api/projects/{last.ProjectId}/scans?skip=2&take=10"))!;
        Assert.Equal("c0", Assert.Single(rest).Commit);
    }

    [RequiresPostgresFact]
    public async Task OpenApi_document_is_served_and_lists_the_main_routes()
    {
        using var client = _server.CreateClient();
        var response = await client.GetAsync(new Uri("/openapi/v1.json", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        using var document = System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var paths = document.RootElement.GetProperty("paths");
        Assert.True(paths.TryGetProperty("/api/projects", out _));
        Assert.True(paths.TryGetProperty("/api/scans", out _));
        Assert.True(paths.TryGetProperty("/api/projects/{id}/findings", out _));
        Assert.True(paths.TryGetProperty("/api/findings/{id}/triage", out _));
        Assert.False(paths.TryGetProperty("/health", out _));
        Assert.False(paths.TryGetProperty("/staff", out _));

        var scheme = document.RootElement.GetProperty("components").GetProperty("securitySchemes").GetProperty("ApiKey");
        Assert.Equal("apiKey", scheme.GetProperty("type").GetString());
        Assert.Equal("header", scheme.GetProperty("in").GetString());
        Assert.Equal("X-Api-Key", scheme.GetProperty("name").GetString());
    }

    [RequiresPostgresFact]
    public async Task Findings_can_be_filtered_by_path()
    {
        using var client = _server.CreateAuthorisedClient();
        var summary = await UploadAsync(client, Sarif(
            ("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High),
            ("cppcheck", "arrayIndexOutOfBounds", "src/a.cpp", 20, Severity.Critical),
            ("cppcheck", "memleak", "src/b.cpp", 5, Severity.Medium)));

        Assert.Equal(3, (await FindingsAsync(client, summary.ProjectId)).Count);

        var forFile = await FindingsAsync(client, summary.ProjectId, "?path=" + Uri.EscapeDataString("src/a.cpp"));
        Assert.Equal(2, forFile.Count);
        Assert.All(forFile, f => Assert.Equal("src/a.cpp", f.Path));
        Assert.Equal(["arrayIndexOutOfBounds", "nullPointer"], forFile.Select(f => f.RuleId).Order(StringComparer.Ordinal));

        Assert.Empty(await FindingsAsync(client, summary.ProjectId, "?path=" + Uri.EscapeDataString("src/missing.cpp")));
        Assert.Single(await FindingsAsync(client, summary.ProjectId, "?state=open&severity=high&path=" + Uri.EscapeDataString("src/a.cpp")));
    }

    [RequiresPostgresFact]
    public async Task Branch_scans_do_not_mark_findings_fixed()
    {
        using var client = _server.CreateAuthorisedClient();
        var a = ("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High);
        var b = ("cppcheck", "memleak", "src/b.cpp", 5, Severity.Medium);

        var first = await UploadAsync(client, Sarif(a, b));
        var branch = await UploadAsync(client, Sarif(a), "feature/x");
        Assert.Equal(0, branch.Fixed);
        Assert.Equal(2, (await FindingsAsync(client, first.ProjectId, "?state=open")).Count);
    }

    [RequiresPostgresFact]
    public async Task Findings_from_engines_that_did_not_run_are_left_open()
    {
        using var client = _server.CreateAuthorisedClient();
        var first = await UploadAsync(client, Sarif(("clang-tidy", "core.NullDereference", "src/a.cpp", 3, Severity.High)));

        // The second upload only contains a cppcheck run, so the clang-tidy finding must not be marked fixed.
        var second = await UploadAsync(client, Sarif(("cppcheck", "memleak", "src/b.cpp", 5, Severity.Medium)));
        Assert.Equal(0, second.Fixed);
        Assert.Equal(2, (await FindingsAsync(client, first.ProjectId, "?state=open")).Count);
    }

    [RequiresPostgresFact]
    public async Task Triage_is_validated_and_audited()
    {
        using var client = _server.CreateAuthorisedClient();
        var summary = await UploadAsync(client, Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)));
        var finding = (await FindingsAsync(client, summary.ProjectId)).Single();

        async Task<HttpStatusCode> Triage(string state, string? reason, DateOnly? expires) =>
            (await client.PostAsJsonAsync($"/api/findings/{finding.Id}/triage", new TriageRequest(state, reason, expires))).StatusCode;

        Assert.Equal(HttpStatusCode.BadRequest, await Triage("fixed", null, null));
        Assert.Equal(HttpStatusCode.BadRequest, await Triage("false_positive", null, null));
        Assert.Equal(HttpStatusCode.BadRequest, await Triage("accepted_risk", "legacy code", DateOnly.FromDateTime(DateTime.UtcNow)));
        Assert.Equal(HttpStatusCode.OK, await Triage("confirmed", null, null));
        Assert.Equal(HttpStatusCode.OK, await Triage("accepted_risk", "Mitigated by input validation upstream", DateOnly.FromDateTime(DateTime.UtcNow).AddDays(90)));

        var updated = await client.GetFromJsonAsync<FindingDto>($"/api/findings/{finding.Id}");
        Assert.Equal("accepted_risk", updated!.State);
        Assert.NotNull(updated.AcceptedRiskExpires);

        var history = (await client.GetFromJsonAsync<List<TriageEventDto>>($"/api/findings/{finding.Id}/history"))!;
        Assert.Equal(["new", "confirmed", "accepted_risk"], history.Select(h => h.ToState));
        Assert.Equal("ci-bot", history[^1].Actor);

        // Triaged findings that disappear are still marked fixed by a default-branch scan; then triage is refused.
        await UploadAsync(client, Sarif(("cppcheck", "memleak", "src/b.cpp", 5, Severity.Medium)));
        Assert.Equal(HttpStatusCode.Conflict, await Triage("confirmed", null, null));
    }

    [RequiresPostgresFact]
    public async Task Invalid_sarif_is_rejected()
    {
        using var client = _server.CreateAuthorisedClient();
        var noFingerprint = """{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a"}}}]}]}]}""";
        var response = await client.PostAsJsonAsync("/api/scans", new UploadScanRequest("demo", "main", null, noFingerprint, null));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        response = await client.PostAsJsonAsync("/api/scans", new UploadScanRequest("demo", "main", null, """{"version":"2.0.0","runs":[]}""", null));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [RequiresPostgresFact]
    public async Task Cli_upload_sends_sarif_and_sbom()
    {
        using var dir = new TempDirectory();
        var sarifFile = Path.Combine(dir.Path, "scan.sarif");
        var sbomFile = Path.Combine(dir.Path, "sbom.json");
        await File.WriteAllTextAsync(sarifFile, Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)));
        await File.WriteAllTextAsync(sbomFile, """{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}""");

        using var http = _server.CreateClient();
        using var output = new StringWriter();
        using var error = new StringWriter();
        var code = await UploadCommand.RunAsync(
            [sarifFile, "--server", "http://localhost/", "--project", "cli-demo", "--branch", "main", "--commit", "abc", "--sbom", sbomFile, "--teamcity"],
            output, error, http, ServerFixture.ApiKey, TestContext.Current.CancellationToken);

        Assert.True(code == CliApp.ExitOk, error.ToString());
        Assert.Contains("1 finding(s), 1 new", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("##teamcity[buildStatus text='{build.status.text}; mrSecScan: 1 new, 0 fixed, 0 reopened']", output.ToString(), StringComparison.Ordinal);

        using var client = _server.CreateAuthorisedClient();
        var project = (await client.GetFromJsonAsync<List<ProjectDto>>("/api/projects"))!.Single(p => p.Name == "cli-demo");
        var scan = (await client.GetFromJsonAsync<List<ScanDto>>($"/api/projects/{project.Id}/scans"))!.Single();
        Assert.True(scan.HasSbom);
        Assert.Equal("ci-bot", scan.UploadedBy);

        var wrongKey = await UploadCommand.RunAsync(
            [sarifFile, "--server", "http://localhost/", "--project", "cli-demo", "--branch", "main"],
            TextWriter.Null, error, http, "wrong", TestContext.Current.CancellationToken);
        Assert.Equal(CliApp.ExitUploadFailed, wrongKey);
    }

    [RequiresPostgresFact]
    public async Task Sbom_download_can_return_spdx()
    {
        using var client = _server.CreateAuthorisedClient();
        var component = new Component("pkg:maven/g/a@1", "Maven", "g", "a", "1", "pom.xml", [], ["MIT"]);
        var now = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var cyclone = CycloneDxWriter.Write(
            new ScanResult("/repo", now, now, [new EngineRun("osv-scanner", "2.8.0", [], [], TimeSpan.Zero, [component])], []),
            "0.1.0",
            "demo",
            Guid.Parse("00000000-0000-0000-0000-000000000001"));
        var upload = await client.PostAsJsonAsync("/api/scans", new UploadScanRequest("sbom-demo", "main", "abc", Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)), cyclone));
        Assert.Equal(HttpStatusCode.Created, upload.StatusCode);
        var summary = (await upload.Content.ReadFromJsonAsync<IngestionSummary>())!;

        var stored = await client.GetAsync(new Uri($"/api/scans/{summary.ScanId}/sbom", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, stored.StatusCode);
        Assert.Equal("application/vnd.cyclonedx+json", stored.Content.Headers.ContentType?.MediaType);
        OfficialSchemas.AssertValid(OfficialSchemas.CycloneDx, await stored.Content.ReadAsStringAsync());

        var spdx = await client.GetAsync(new Uri($"/api/scans/{summary.ScanId}/sbom?format=spdx", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, spdx.StatusCode);
        Assert.Equal("application/spdx+json", spdx.Content.Headers.ContentType?.MediaType);
        var spdxJson = await spdx.Content.ReadAsStringAsync();
        OfficialSchemas.AssertValid(OfficialSchemas.Spdx, spdxJson);
        Assert.Contains("pkg:maven/g/a@1", spdxJson, StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync(new Uri($"/api/scans/{summary.ScanId}/sbom?format=xml", UriKind.Relative))).StatusCode);

        var spdxUpload = await client.PostAsJsonAsync("/api/scans", new UploadScanRequest("sbom-spdx", "main", "abc", Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)), spdxJson));
        Assert.Equal(HttpStatusCode.Created, spdxUpload.StatusCode);
        var spdxSummary = (await spdxUpload.Content.ReadFromJsonAsync<IngestionSummary>())!;
        var converted = await client.GetStringAsync(new Uri($"/api/scans/{spdxSummary.ScanId}/sbom", UriKind.Relative));
        OfficialSchemas.AssertValid(OfficialSchemas.CycloneDx, converted);
        Assert.Contains("\"bomFormat\"", converted, StringComparison.Ordinal);
        OfficialSchemas.AssertValid(OfficialSchemas.Spdx, await client.GetStringAsync(new Uri($"/api/scans/{spdxSummary.ScanId}/sbom?format=spdx", UriKind.Relative)));
    }

    [RequiresPostgresFact]
    public async Task Projects_can_be_created_once()
    {
        using var client = _server.CreateAuthorisedClient();
        var created = await client.PostAsJsonAsync("/api/projects", new CreateProjectRequest("svc", "https://example.invalid/svc.git", "develop"));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await client.PostAsJsonAsync("/api/projects", new CreateProjectRequest("svc", null, null))).StatusCode);
        var projects = await client.GetFromJsonAsync<List<ProjectDto>>("/api/projects");
        Assert.Equal("develop", projects!.Single().DefaultBranch);
    }

    [RequiresPostgresFact]
    public async Task Depot_path_default_branch_marks_findings_fixed()
    {
        using var client = _server.CreateAuthorisedClient();
        var created = await client.PostAsJsonAsync("/api/projects", new CreateProjectRequest("p4-main", null, "//depot/Product/MAIN/..."));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var project = (await created.Content.ReadFromJsonAsync<ProjectDto>())!;
        Assert.Equal("//depot/Product/MAIN", project.DefaultBranch);

        var a = ("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High);
        var b = ("cppcheck", "memleak", "src/b.cpp", 5, Severity.Medium);
        var first = await UploadProjectAsync(client, "p4-main", Sarif(a, b), "//depot/Product/MAIN/", "1001");
        Assert.Equal(2, first.New);
        Assert.Equal(1, first.NewBySeverity["high"]);
        Assert.Equal(1, first.NewBySeverity["medium"]);

        var other = await UploadProjectAsync(client, "p4-main", Sarif(a), "//depot/Product/DEV", "1002");
        Assert.Equal(0, other.Fixed);
        Assert.Equal(2, (await FindingsAsync(client, first.ProjectId, "?state=open")).Count);

        var second = await UploadProjectAsync(client, "p4-main", Sarif(a), "//depot/Product/MAIN/...", "1003");
        Assert.Equal(1, second.Fixed);
        Assert.Equal(0, second.New);
        Assert.Empty(second.NewBySeverity);
        Assert.Single(await FindingsAsync(client, first.ProjectId, "?state=open"));

        var scans = await client.GetFromJsonAsync<List<ScanDto>>($"/api/projects/{first.ProjectId}/scans");
        Assert.Contains(scans!, s => s.Branch == "//depot/Product/MAIN" && s.Commit == "1003");

        var findings = await FindingsAsync(client, first.ProjectId, "?includeDuplicates=true");
        var kept = Assert.Single(findings, f => f.RuleId == "nullPointer");
        var gone = Assert.Single(findings, f => f.RuleId == "memleak");
        Assert.Equal("1001", kept.IntroducedCommit);
        Assert.Null(kept.FixedCommit);
        Assert.Equal("1001", gone.IntroducedCommit);
        Assert.Equal("1003", gone.FixedCommit);
        Assert.Equal("fixed", gone.State);
    }

    [RequiresPostgresFact]
    public async Task Shelf_upload_reports_new_findings_and_does_not_change_state()
    {
        using var client = _server.CreateAuthorisedClient();
        var created = await client.PostAsJsonAsync("/api/projects", new CreateProjectRequest("p4-shelf", null, "//depot/Product/MAIN"));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        var known = ("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High);
        var extra = ("cppcheck", "memleak", "src/b.cpp", 5, Severity.Medium);
        var first = await UploadProjectAsync(client, "p4-shelf", Sarif(known, extra), "//depot/Product/MAIN", "2001");
        var fixedScan = await UploadProjectAsync(client, "p4-shelf", Sarif(known), "//depot/Product/MAIN", "2002");
        Assert.Equal(1, fixedScan.Fixed);

        var shelf = await UploadProjectAsync(client, "p4-shelf", Sarif(known, extra), "shelf/2003", "2003");
        Assert.Equal(1, shelf.New);
        Assert.Equal(0, shelf.Fixed);
        Assert.Equal(0, shelf.Reopened);
        Assert.Equal(1, shelf.NewBySeverity["medium"]);
        Assert.Single(shelf.NewFingerprints!);

        var findings = await FindingsAsync(client, first.ProjectId, "?includeDuplicates=true");
        Assert.Equal(2, findings.Count);
        var stillFixed = Assert.Single(findings, f => f.RuleId == "memleak");
        Assert.Equal("fixed", stillFixed.State);
        Assert.Equal("2002", stillFixed.FixedCommit);
        Assert.Equal("new", Assert.Single(findings, f => f.RuleId == "nullPointer").State);

        var onlyKnown = await UploadProjectAsync(client, "p4-shelf", Sarif(known), "shelf/2004", "2004");
        Assert.Equal(0, onlyKnown.New);
        Assert.Empty(onlyKnown.NewFingerprints!);
        Assert.Single(await FindingsAsync(client, first.ProjectId, "?state=open"));

        var scans = await client.GetFromJsonAsync<List<ScanDto>>($"/api/projects/{first.ProjectId}/scans");
        Assert.Contains(scans!, s => s.Branch == "shelf/2003" && s.Commit == "2003" && s.New == 1 && s.Fixed == 0);
    }

    [RequiresPostgresFact]
    public async Task Cli_shelf_upload_prints_only_new_findings()
    {
        using var dir = new TempDirectory();
        var baseline = Path.Combine(dir.Path, "baseline.sarif");
        var shelf = Path.Combine(dir.Path, "shelf.sarif");
        await File.WriteAllTextAsync(baseline, Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)));
        await File.WriteAllTextAsync(shelf, Sarif(
            ("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High),
            ("cppcheck", "memleak", "src/b.cpp", 5, Severity.Medium)));

        using var http = _server.CreateClient();
        using (var setup = new StringWriter())
        {
            var code = await UploadCommand.RunAsync(
                [baseline, "--server", "http://localhost/", "--project", "shelf-cli", "--branch", "//depot/Product/MAIN", "--commit", "3001"],
                setup, TextWriter.Null, http, ServerFixture.ApiKey, TestContext.Current.CancellationToken);
            Assert.Equal(CliApp.ExitOk, code);
        }

        using var output = new StringWriter();
        using var error = new StringWriter();
        var shelfCode = await UploadCommand.RunAsync(
            [shelf, "--server", "http://localhost/", "--project", "shelf-cli", "--branch", "shelf/3002", "--commit", "3002", "--teamcity"],
            output, error, http, ServerFixture.ApiKey, TestContext.Current.CancellationToken);
        Assert.Equal(CliApp.ExitOk, shelfCode);
        var text = output.ToString();
        Assert.Contains("New findings in this shelf: 1", text, StringComparison.Ordinal);
        Assert.Contains("memleak", text, StringComparison.Ordinal);
        Assert.Contains("##teamcity[inspection ", text, StringComparison.Ordinal);
        Assert.DoesNotContain("nullPointer", text, StringComparison.Ordinal);
    }

    [RequiresPostgresFact]
    public async Task Cli_fail_on_new_fails_only_for_new_findings_at_the_threshold()
    {
        using var dir = new TempDirectory();
        var high = Path.Combine(dir.Path, "high.sarif");
        var medium = Path.Combine(dir.Path, "medium.sarif");
        await File.WriteAllTextAsync(high, Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)));
        await File.WriteAllTextAsync(medium, Sarif(
            ("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High),
            ("cppcheck", "memleak", "src/b.cpp", 5, Severity.Medium)));

        using var http = _server.CreateClient();
        async Task<(int Code, string Output, string Error)> Upload(string sarif, params string[] extra)
        {
            using var output = new StringWriter();
            using var error = new StringWriter();
            var args = new List<string> { sarif, "--server", "http://localhost/", "--project", "new-gate", "--branch", "//depot/Product/MAIN", "--commit", "2001", "--fail-on-new", "high", "--teamcity" };
            args.AddRange(extra);
            var code = await UploadCommand.RunAsync([.. args], output, error, http, ServerFixture.ApiKey, TestContext.Current.CancellationToken);
            return (code, output.ToString(), error.ToString());
        }

        var first = await Upload(high);
        Assert.Equal(CliApp.ExitPolicyFailed, first.Code);
        Assert.Contains("1 new finding(s) at or above 'high'", first.Error, StringComparison.Ordinal);
        Assert.Contains("identity='mrsecscan_fail_on_new_high'", first.Output, StringComparison.Ordinal);

        var again = await Upload(high);
        Assert.Equal(CliApp.ExitOk, again.Code);
        Assert.DoesNotContain("mrsecscan_fail_on_new_high", again.Output, StringComparison.Ordinal);

        var lower = await Upload(medium);
        Assert.Equal(CliApp.ExitOk, lower.Code);
        Assert.Contains("1 new", lower.Output, StringComparison.Ordinal);
    }

    private static async Task<IngestionSummary> UploadProjectAsync(HttpClient client, string project, string sarif, string branch, string commit)
    {
        var response = await client.PostAsJsonAsync("/api/scans", new UploadScanRequest(project, branch, commit, sarif, null));
        Assert.True(response.StatusCode == HttpStatusCode.Created, await response.Content.ReadAsStringAsync());
        return (await response.Content.ReadFromJsonAsync<IngestionSummary>())!;
    }
}

public class TriageValidationTests
{
    private static readonly DateOnly Today = new(2026, 12, 19);

    [Theory]
    [InlineData("confirmed", null, null, true)]
    [InlineData("reopened", null, null, false)]
    [InlineData("fixed", null, null, false)]
    [InlineData("wont_fix", null, null, false)]
    [InlineData("wont_fix", "Product retired in Q1", null, true)]
    [InlineData("accepted_risk", "ok", "2026-12-19", false)]
    [InlineData("accepted_risk", "ok", "2027-03-01", true)]
    [InlineData("accepted_risk", "ok", null, false)]
    public void Validates_triage_requests(string state, string? reason, string? expires, bool valid)
    {
        var request = new TriageRequest(state, reason, expires is null ? null : DateOnly.Parse(expires, System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal(valid, Endpoints.ValidateTriage(request, Today).Count == 0);
    }
}

public class UploadCommandTests
{
    private static async Task<(int Code, string Err)> Run(string? apiKey, params string[] args)
    {
        using var http = new HttpClient();
        using var error = new StringWriter();
        var code = await UploadCommand.RunAsync(args, TextWriter.Null, error, http, apiKey, TestContext.Current.CancellationToken);
        return (code, error.ToString());
    }

    [Fact]
    public async Task Requires_server_project_and_branch()
    {
        var (code, err) = await Run("key", "scan.sarif", "--server", "https://scan.example");
        Assert.Equal(CliApp.ExitUsage, code);
        Assert.Contains("--project", err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Requires_api_key_from_environment()
    {
        var (code, err) = await Run(null, "scan.sarif", "--server", "https://scan.example", "--project", "p", "--branch", "main");
        Assert.Equal(CliApp.ExitUsage, code);
        Assert.Contains(UploadCommand.ApiKeyVariable, err, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://scan.example")]
    [InlineData("ftp://scan.example")]
    [InlineData("not a url")]
    public async Task Refuses_to_send_the_key_in_clear_text(string server)
    {
        var (code, err) = await Run("key", "scan.sarif", "--server", server, "--project", "p", "--branch", "main");
        Assert.Equal(CliApp.ExitUsage, code);
        Assert.Contains("https", err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Allow_http_permits_private_network_servers()
    {
        var (code, err) = await Run("key", "/nonexistent/scan.sarif", "--server", "http://server:8080", "--project", "p", "--branch", "main", "--allow-http");
        Assert.Equal(CliApp.ExitUsage, code);
        Assert.Contains("Could not read input", err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Reports_missing_input_file()
    {
        var (code, err) = await Run("key", "/nonexistent/scan.sarif", "--server", "http://127.0.0.1:1", "--project", "p", "--branch", "main");
        Assert.Equal(CliApp.ExitUsage, code);
        Assert.Contains("Could not read input", err, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fail_on_new_needs_a_severity()
    {
        var (code, err) = await Run("key", "scan.sarif", "--server", "https://scan.example", "--project", "p", "--branch", "main", "--fail-on-new", "severe");
        Assert.Equal(CliApp.ExitUsage, code);
        Assert.Contains("--fail-on-new", err, StringComparison.Ordinal);
    }
}
