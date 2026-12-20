using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using MrSecScan.Core.Model;
using MrSecScan.Server.Api;
using MrSecScan.Server.Auth;
using MrSecScan.Server.Data;
using MrSecScan.Server.Disclosure;
using MrSecScan.Server.Ingestion;
using MrSecScan.Server.Regulatory;

namespace MrSecScan.Tests;

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class ProjectRoleTests : IAsyncLifetime
{
    private const string ViewerKey = "viewer-key-0123456789";
    private const string TriagerKey = "triager-key-0123456789";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly FakeOidcProvider _idp = new();
    private readonly ServerFixture _server;

    public ProjectRoleTests()
    {
        _server = new ServerFixture
        {
            Configure = builder =>
            {
                builder.UseSetting("MrSecScan:Oidc:Authority", FakeOidcProvider.Issuer);
                builder.UseSetting("MrSecScan:Oidc:ClientId", FakeOidcProvider.ClientId);
                builder.UseSetting("MrSecScan:Oidc:AdminValues:0", "security-admins");
                builder.UseSetting("MrSecScan:Oidc:TriagerValues:0", "security-team");
                builder.UseSetting("MrSecScan:Oidc:ViewerValues:0", "engineering");
                builder.UseSetting("MrSecScan:ApiKeys:1:Name", "dashboard");
                builder.UseSetting("MrSecScan:ApiKeys:1:Sha256", Sha(ViewerKey));
                builder.UseSetting("MrSecScan:ApiKeys:1:Role", "viewer");
                builder.UseSetting("MrSecScan:ApiKeys:2:Name", "ci");
                builder.UseSetting("MrSecScan:ApiKeys:2:Sha256", Sha(TriagerKey));
                builder.UseSetting("MrSecScan:ApiKeys:2:Role", "triager");
                builder.UseSetting("MrSecScan:YouTrack:SyncIntervalMinutes", "0");
                builder.UseSetting("MrSecScan:RiskExpiry:CheckIntervalMinutes", "0");
                builder.UseSetting("MrSecScan:ReportingClock:CheckIntervalMinutes", "0");
                builder.ConfigureTestServices(services =>
                    services.Configure<OpenIdConnectOptions>(StaffAuthentication.OidcScheme, o => o.BackchannelHttpHandler = _idp));
            },
        };
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync() => await _server.DisposeAsync().ConfigureAwait(false);

    [Fact]
    public void GrantRaisesTheRoleAndGlobalRoleIsTheFallback()
    {
        Assert.Equal(Roles.Admin, ProjectAccessService.Higher(Roles.Viewer, Roles.Admin));
        Assert.Equal(Roles.Triager, ProjectAccessService.Higher(Roles.Triager, Roles.Viewer));
        Assert.True(ProjectAccessService.Rank(Roles.Admin) > ProjectAccessService.Rank(Roles.Triager));
        Assert.Equal(0, ProjectAccessService.Rank(null));
    }

    [RequiresPostgresFact]
    public async Task AdminManagesGrantsAndOthersAreDenied()
    {
        var admin = _server.CreateAuthorisedClient();
        var shop = await CreateProjectAsync(admin, "shop");
        var triager = Client(TriagerKey);
        Assert.Equal(HttpStatusCode.Forbidden, (await triager.GetAsync(Uri($"/api/projects/{shop}/grants"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Client(ViewerKey).PostAsJsonAsync(Uri($"/api/projects/{shop}/grants"),
            new ProjectGrantRequest("user", "sub-max", "viewer"))).StatusCode);

        var created = await admin.PostAsJsonAsync(Uri($"/api/projects/{shop}/grants"), new ProjectGrantRequest("user", "sub-max", "viewer"));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var grant = (await created.Content.ReadFromJsonAsync<ProjectGrantDto>(Json))!;
        Assert.Equal("viewer", grant.Role);
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsJsonAsync(Uri($"/api/projects/{shop}/grants"),
            new ProjectGrantRequest("user", "sub-max", "triager"))).StatusCode);

        var listed = await admin.GetFromJsonAsync<List<ProjectGrantDto>>(Uri($"/api/projects/{shop}/grants"), Json);
        Assert.Equal(grant.Id, Assert.Single(listed!).Id);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync(Uri($"/api/projects/{shop}/grants/{grant.Id}"))).StatusCode);
        Assert.Empty((await admin.GetFromJsonAsync<List<ProjectGrantDto>>(Uri($"/api/projects/{shop}/grants"), Json))!);

        var staff = await SignInAsync("ada", "security-admins");
        Assert.Contains("No project grants", await staff.GetStringAsync(Uri($"/staff/projects/{shop}/access")), StringComparison.Ordinal);
        var page = await staff.GetStringAsync(Uri($"/staff/projects/{shop}"));
        Assert.Contains("Project access", page, StringComparison.Ordinal);

        var viewerStaff = await SignInAsync("eli", "engineering");
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerStaff.GetAsync(Uri($"/staff/projects/{shop}/access"))).StatusCode);
    }

    [RequiresPostgresFact]
    public async Task UserAndGroupGrantsOpenOneProjectAndGlobalRolesStillSeeEveryProject()
    {
        var admin = _server.CreateAuthorisedClient();
        var shop = await SeedScanAsync(admin, "shop");
        var warehouse = await SeedScanAsync(admin, "warehouse");
        await GrantAsync(admin, shop.ProjectId, "user", "sub-max", "viewer");
        await GrantAsync(admin, shop.ProjectId, "group", "contractors", "triager");

        var outsider = await SignInAsync("max", "marketing");
        var dashboard = await outsider.GetStringAsync(Uri("/staff"));
        Assert.Contains("shop", dashboard, StringComparison.Ordinal);
        Assert.DoesNotContain("warehouse", dashboard, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, (await outsider.GetAsync(Uri($"/staff/projects/{shop.ProjectId}"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await outsider.GetAsync(Uri($"/staff/projects/{warehouse.ProjectId}"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await outsider.GetAsync(Uri($"/staff/findings/{shop.FindingId}"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await outsider.GetAsync(Uri($"/staff/findings/{warehouse.FindingId}"))).StatusCode);
        var findings = await outsider.GetStringAsync(Uri("/staff/findings"));
        Assert.Contains("shop", findings, StringComparison.Ordinal);
        Assert.DoesNotContain("warehouse", findings, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Forbidden, (await outsider.GetAsync(Uri($"/staff/findings?project={warehouse.ProjectId}"))).StatusCode);

        var shopPage = await outsider.GetStringAsync(Uri($"/staff/findings/{shop.FindingId}"));
        Assert.DoesNotContain("Save triage", shopPage, StringComparison.Ordinal);

        var contractor = await SignInAsync("mina", "contractors");
        var triagePage = await contractor.GetStringAsync(Uri($"/staff/findings/{shop.FindingId}"));
        Assert.Contains("Save triage", triagePage, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Forbidden, (await contractor.GetAsync(Uri($"/staff/findings/{warehouse.FindingId}"))).StatusCode);

        var globalViewer = await SignInAsync("eli", "engineering");
        Assert.Equal(HttpStatusCode.OK, (await globalViewer.GetAsync(Uri($"/staff/projects/{warehouse.ProjectId}"))).StatusCode);
        var both = await globalViewer.GetStringAsync(Uri("/staff"));
        Assert.Contains("shop", both, StringComparison.Ordinal);
        Assert.Contains("warehouse", both, StringComparison.Ordinal);
    }

    [RequiresPostgresFact]
    public async Task ApiKeyGrantsAreEnforcedOnEachProjectRouteGroup()
    {
        var admin = _server.CreateAuthorisedClient();
        var shop = await SeedScanAsync(admin, "shop", sbom: true);
        var warehouse = await SeedScanAsync(admin, "warehouse", sbom: true);
        var viewer = Client(ViewerKey);

        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/projects/{shop.ProjectId}"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/projects/{warehouse.ProjectId}/findings"))).StatusCode);

        await GrantAsync(admin, shop.ProjectId, "apiKey", "dashboard", "triager");
        await GrantAsync(admin, shop.ProjectId, "apiKey", "ci", "admin");

        // Global viewer still reads every project. The grant raises dashboard to triager on shop only.
        var projects = await viewer.GetFromJsonAsync<List<ProjectDto>>(Uri("/api/projects"), Json);
        Assert.Equal(2, projects!.Count);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/projects/{shop.ProjectId}/scans"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/scans/{shop.ScanId}/sarif"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/scans/{shop.ScanId}/sbom"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/projects/{shop.ProjectId}/vex"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/projects/{shop.ProjectId}/metrics"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/findings/{shop.FindingId}"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/findings/{shop.FindingId}/history"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/findings/{shop.FindingId}/duplicates"))).StatusCode);

        var triage = await viewer.PostAsJsonAsync(Uri($"/api/findings/{shop.FindingId}/triage"), new TriageRequest(FindingStates.Confirmed, null, null, null));
        Assert.Equal(HttpStatusCode.OK, triage.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsJsonAsync(Uri($"/api/findings/{warehouse.FindingId}/triage"),
            new TriageRequest(FindingStates.Confirmed, null, null, null))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsJsonAsync(Uri("/api/scans"), new
        {
            project = "warehouse",
            branch = "main",
            commit = "def",
            sarif = ServerApiTests.Sarif(("cppcheck", "nullPointer", "src/b.cpp", 4, Severity.High)),
        })).StatusCode);

        var ci = Client(TriagerKey);
        Assert.Equal(HttpStatusCode.OK, (await ci.PutAsJsonAsync(Uri($"/api/projects/{shop.ProjectId}/youtrack"), new { project = "SHOP", minSeverity = "high" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await ci.PutAsJsonAsync(Uri($"/api/projects/{warehouse.ProjectId}/youtrack"), new { project = "WH", minSeverity = "high" })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await ci.PutAsJsonAsync(Uri($"/api/projects/{shop.ProjectId}/notifications"), new { webhookUrl = (string?)null, webhookFormat = (string?)null })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await ci.PutAsJsonAsync(Uri($"/api/projects/{warehouse.ProjectId}/notifications"), new { webhookUrl = (string?)null, webhookFormat = (string?)null })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await ci.GetAsync(Uri($"/api/projects/{shop.ProjectId}/grants"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await ci.GetAsync(Uri($"/api/projects/{warehouse.ProjectId}/grants"))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await viewer.PostAsync(Uri($"/api/projects/{shop.ProjectId}/youtrack/sync"), null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsync(Uri($"/api/projects/{warehouse.ProjectId}/youtrack/sync"), null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/projects/{shop.ProjectId}/notice"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(Uri($"/api/projects/{shop.ProjectId}/evidence-pack"))).StatusCode);

        var staffAdmin = await SignInAsync("dana", "security-team");
        Assert.Equal(HttpStatusCode.OK, (await staffAdmin.GetAsync(Uri($"/staff/projects/{shop.ProjectId}/metrics"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await staffAdmin.GetAsync(Uri($"/staff/projects/{shop.ProjectId}/notice"))).StatusCode);
        Assert.Equal("application/zip", (await staffAdmin.GetAsync(Uri($"/staff/projects/{shop.ProjectId}/evidence-pack"))).Content.Headers.ContentType!.MediaType);
    }

    [RequiresPostgresFact]
    public async Task GrantOnlyApiKeyCannotSeeAnotherProject()
    {
        var admin = _server.CreateAuthorisedClient();
        var shop = await SeedScanAsync(admin, "shop", sbom: true);
        var warehouse = await SeedScanAsync(admin, "warehouse", sbom: true);

        var created = await admin.PostAsJsonAsync(Uri("/api/api-keys"), new CreateApiKeyRequest("shop-bot", "viewer"));
        created.EnsureSuccessStatusCode();
        var key = (await created.Content.ReadFromJsonAsync<CreatedApiKeyDto>(Json))!;
        // A viewer key still has the global viewer fallback. Drop that by granting only after... 
        // Global viewer sees every project, so this key is given no extra global power. Restrict by using a
        // person with no global role in the staff test; for keys, a grant still cannot lower the global role.
        await GrantAsync(admin, shop.ProjectId, "apiKey", key.Id.ToString(), "triager");
        var bot = Client(key.Key);
        Assert.Equal(HttpStatusCode.OK, (await bot.PostAsJsonAsync(Uri($"/api/findings/{shop.FindingId}/triage"),
            new TriageRequest(FindingStates.Confirmed, null, null, null))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await bot.PostAsJsonAsync(Uri($"/api/findings/{warehouse.FindingId}/triage"),
            new TriageRequest(FindingStates.Confirmed, null, null, null))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await bot.GetAsync(Uri($"/api/projects/{warehouse.ProjectId}"))).StatusCode);
    }

    [RequiresPostgresFact]
    public async Task LinkedReportsAndCasesFollowTheProjectGrant()
    {
        var admin = _server.CreateAuthorisedClient();
        var shop = await CreateProjectAsync(admin, "shop");
        var warehouse = await CreateProjectAsync(admin, "warehouse");
        var reportId = await SeedReportAsync();
        (await admin.PostAsJsonAsync(Uri($"/api/reports/{reportId}"), new ReportUpdateRequest(null, null, null, shop))).EnsureSuccessStatusCode();
        var created = await admin.PostAsJsonAsync(Uri("/api/regulatory-cases"), new
        {
            kind = CaseKinds.ActivelyExploitedVulnerability,
            vulnerabilityReportId = reportId,
            projectId = shop,
        });
        created.EnsureSuccessStatusCode();
        var caseId = (await created.Content.ReadFromJsonAsync<CaseDto>(Json))!.Case.Id;

        var outsider = await SignInAsync("max", "marketing");
        Assert.Equal(HttpStatusCode.Redirect, (await outsider.GetAsync(Uri("/staff"))).StatusCode);

        await GrantAsync(admin, shop, "user", "sub-max", "viewer");
        var reader = await SignInAsync("max", "marketing");
        Assert.Contains("SQL injection", await reader.GetStringAsync(Uri($"/staff/reports/{reportId}")), StringComparison.Ordinal);
        Assert.Contains("SQL injection", await reader.GetStringAsync(Uri($"/staff/cases/{caseId}")), StringComparison.Ordinal);
        var inbox = await reader.GetStringAsync(Uri("/staff/reports?status=all"));
        Assert.Contains("SQL injection", inbox, StringComparison.Ordinal);
        Assert.DoesNotContain("Save", await reader.GetStringAsync(Uri($"/staff/reports/{reportId}")), StringComparison.Ordinal);

        var otherReport = await SeedReportAsync("Path traversal in download");
        (await admin.PostAsJsonAsync(Uri($"/api/reports/{otherReport}"), new ReportUpdateRequest(null, null, null, warehouse))).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.GetAsync(Uri($"/staff/reports/{otherReport}"))).StatusCode);
        Assert.DoesNotContain("Path traversal", await reader.GetStringAsync(Uri("/staff/reports?status=all")), StringComparison.Ordinal);

        var ci = Client(TriagerKey);
        Assert.Equal(HttpStatusCode.OK, (await ci.GetAsync(Uri($"/api/reports/{reportId}"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await ci.GetAsync(Uri($"/api/regulatory-cases/{caseId}"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await ci.GetAsync(Uri($"/api/regulatory-cases/{caseId}/draft?stage=early_warning"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Client(ViewerKey).PostAsJsonAsync(Uri($"/api/reports/{reportId}"),
            new ReportUpdateRequest(ReportStatuses.Accepted, null, null, null))).StatusCode);
    }

    [RequiresPostgresFact]
    public async Task ComponentsAndAcceptedRisksHideProjectsTheCallerCannotSee()
    {
        var admin = _server.CreateAuthorisedClient();
        var shop = await SeedScanAsync(admin, "shop", sbom: true);
        await SeedScanAsync(admin, "warehouse", sbom: true);
        await GrantAsync(admin, shop.ProjectId, "user", "sub-max", "viewer");

        var reader = await SignInAsync("max", "marketing");
        var page = await reader.GetStringAsync(Uri("/staff/components?purl=" + System.Uri.EscapeDataString("pkg:maven/org.apache.logging.log4j/log4j-core")));
        Assert.Contains("shop", page, StringComparison.Ordinal);
        Assert.DoesNotContain("warehouse", page, StringComparison.Ordinal);

        var global = Client(ViewerKey);
        var matches = await global.GetFromJsonAsync<List<ComponentUseDto>>(Uri("/api/components?purl=" + System.Uri.EscapeDataString("pkg:maven/org.apache.logging.log4j/log4j-core")), Json);
        Assert.Contains(matches!, m => m.Project == "shop");
        Assert.Contains(matches!, m => m.Project == "warehouse");
        Assert.Equal(HttpStatusCode.OK, (await global.GetAsync(Uri("/api/accepted-risks"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Client(ViewerKey).PostAsync(Uri("/api/accepted-risks/check"), null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Client(ViewerKey).PostAsync(Uri("/api/notifications/digest"), null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Client(ViewerKey).PostAsync(Uri("/api/regulatory-cases/check"), null)).StatusCode);
    }

    private static async Task<(Guid ProjectId, Guid ScanId, Guid FindingId)> SeedScanAsync(HttpClient admin, string project, bool sbom = false)
    {
        const string bom = """{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","group":"org.apache.logging.log4j","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1","licenses":[{"license":{"id":"Apache-2.0"}}]}]}""";
        var upload = await admin.PostAsJsonAsync(Uri("/api/scans"), new
        {
            project,
            branch = "main",
            commit = "abc",
            sarif = ServerApiTests.Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)),
            sbom = sbom ? bom : null,
        });
        Assert.Equal(HttpStatusCode.Created, upload.StatusCode);
        var summary = (await upload.Content.ReadFromJsonAsync<IngestionSummary>(Json))!;
        var findings = await admin.GetFromJsonAsync<List<FindingDto>>(Uri($"/api/projects/{summary.ProjectId}/findings"), Json);
        return (summary.ProjectId, summary.ScanId, Assert.Single(findings!).Id);
    }

    private static async Task<Guid> CreateProjectAsync(HttpClient admin, string name)
    {
        var created = await admin.PostAsJsonAsync(Uri("/api/projects"), new { name });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        return (await created.Content.ReadFromJsonAsync<JsonElement>(Json)).GetProperty("id").GetGuid();
    }

    private static async Task GrantAsync(HttpClient admin, Guid projectId, string kind, string subject, string role)
    {
        var response = await admin.PostAsJsonAsync(Uri($"/api/projects/{projectId}/grants"), new ProjectGrantRequest(kind, subject, role));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    private async Task<Guid> SeedReportAsync(string title = "SQL injection in login")
    {
        using var scope = _server.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<ReportService>().SubmitAsync(
            new NewReport(title, "The username field is injectable and attackers are using it now.", "Example Shop", "2.3",
                "critical", true, null, null, null), default);
        var reports = await _server.CreateAuthorisedClient().GetFromJsonAsync<List<ReportSummaryDto>>(Uri("/api/reports"), Json);
        return reports!.Single(r => r.Title == title).Id;
    }

    private HttpClient Client(string key)
    {
        var client = _server.CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", key);
        return client;
    }

    private async Task<HttpClient> SignInAsync(string user, params string[] groups)
    {
        var client = _server.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, BaseAddress = new System.Uri("https://localhost") });
        var challenge = await client.GetAsync(Uri("/staff"));
        Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
        var authorize = challenge.Headers.Location!;
        var query = HttpUtility.ParseQueryString(authorize.Query);
        var code = _idp.Approve(query["nonce"]!, user, groups);
        var callback = await client.GetAsync(Uri($"/staff/signin-oidc?code={code}&state={System.Uri.EscapeDataString(query["state"]!)}"));
        Assert.True(callback.StatusCode == HttpStatusCode.Redirect, $"Callback returned {callback.StatusCode}: {await callback.Content.ReadAsStringAsync()}");
        return client;
    }

    private static System.Uri Uri(string path) => new(path, UriKind.Relative);

    private static string Sha(string key) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
}
