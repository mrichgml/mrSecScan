using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Web;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using MrSecScan.Core.Model;
using MrSecScan.Server.Api;
using MrSecScan.Server.Auth;
using MrSecScan.Server.Data;
using MrSecScan.Server.Disclosure;
using MrSecScan.Server.Ingestion;
using MrSecScan.Server.Regulatory;

namespace MrSecScan.Tests;

/// <summary>A minimal OpenID Connect provider: discovery, JWKS and a token endpoint that issues signed ID tokens.</summary>
internal sealed class FakeOidcProvider : HttpMessageHandler
{
    public const string Issuer = "https://idp.example.test";
    public const string ClientId = "mrsecscan";

    private readonly RsaSecurityKey _key = new(RSA.Create(2048)) { KeyId = "test-key" };
    private readonly Dictionary<string, (string Nonce, string User, string[] Groups)> _codes = [];

    /// <summary>Approves a sign-in: returns the code the provider would send back to the redirect URI.</summary>
    public string Approve(string nonce, string user, params string[] groups)
    {
        var code = Guid.NewGuid().ToString("N");
        _codes[code] = (nonce, user, groups);
        return code;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var path = request.RequestUri!.AbsolutePath;
        object body;
        if (path == "/.well-known/openid-configuration")
        {
            body = new Dictionary<string, object>
            {
                ["issuer"] = Issuer,
                ["authorization_endpoint"] = Issuer + "/authorize",
                ["token_endpoint"] = Issuer + "/token",
                ["jwks_uri"] = Issuer + "/jwks",
                ["end_session_endpoint"] = Issuer + "/logout",
                ["response_types_supported"] = new[] { "code" },
                ["subject_types_supported"] = new[] { "public" },
                ["id_token_signing_alg_values_supported"] = new[] { "RS256" },
                ["code_challenge_methods_supported"] = new[] { "S256" },
            };
        }
        else if (path == "/jwks")
        {
            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(_key);
            body = new { keys = new[] { new { kty = "RSA", use = "sig", alg = "RS256", kid = jwk.Kid, n = jwk.N, e = jwk.E } } };
        }
        else if (path == "/token")
        {
            var form = HttpUtility.ParseQueryString(await request.Content!.ReadAsStringAsync(cancellationToken));
            if (form["grant_type"] != "authorization_code" || string.IsNullOrEmpty(form["code_verifier"]) || !_codes.Remove(form["code"]!, out var grant))
            {
                return new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = JsonContent.Create(new { error = "invalid_grant" }) };
            }

            var now = DateTime.UtcNow;
            var claims = new Dictionary<string, object>
            {
                ["sub"] = "sub-" + grant.User,
                ["preferred_username"] = grant.User,
                ["email"] = grant.User + "@example.com",
                ["nonce"] = grant.Nonce,
                ["roles"] = grant.Groups,
            };
            var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Issuer,
                Audience = ClientId,
                IssuedAt = now,
                NotBefore = now,
                Expires = now.AddMinutes(5),
                Claims = claims,
                SigningCredentials = new SigningCredentials(_key, SecurityAlgorithms.RsaSha256),
            });
            body = new { access_token = "unused", token_type = "Bearer", expires_in = 300, id_token = token };
        }
        else
        {
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(body) };
    }
}

public sealed class StaffRoleMappingTests
{
    [Fact]
    public void HighestMappedRoleWinsAndImpliesLowerOnes()
    {
        var options = new OidcOptions();
        options.AdminValues.Add("sec-admins");
        options.TriagerValues.Add("sec-team");
        options.ViewerValues.Add("engineering");

        Assert.Equal([Roles.Triager, Roles.Viewer], options.MapRoles(["engineering", "sec-team"]));
        Assert.Equal([Roles.Admin, Roles.Triager, Roles.Viewer], options.MapRoles(["sec-admins"]));
        Assert.Empty(options.MapRoles(["marketing"]));

        var external = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "42"), new Claim("preferred_username", "ana"), new Claim("roles", "engineering"), new Claim("secret_claim", "x")], "oidc"));
        var principal = StaffAuthentication.BuildPrincipal(external, options);
        Assert.Equal("ana", principal.Identity!.Name);
        Assert.True(principal.IsInRole(Roles.Viewer));
        Assert.False(principal.IsInRole(Roles.Triager));
        Assert.Equal("engineering", principal.FindFirst(AccessClaims.Group)?.Value);
        Assert.Null(principal.FindFirst("secret_claim"));
    }
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class StaffTests : IAsyncLifetime
{
    private const string ViewerKey = "viewer-key-0123456789";
    private const string TriagerKey = "triager-key-0123456789";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly FakeOidcProvider _idp = new();
    private readonly ServerFixture _server;

    public StaffTests()
    {
        _server = new ServerFixture
        {
            Configure = builder =>
            {
                builder.UseSetting("MrSecScan:Oidc:Authority", FakeOidcProvider.Issuer);
                builder.UseSetting("MrSecScan:Oidc:ClientId", FakeOidcProvider.ClientId);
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

    [RequiresPostgresFact]
    public async Task TriagerSignsInAndHandlesReportsAndCases()
    {
        var reportId = await SeedReportAsync();
        var api = _server.CreateAuthorisedClient();
        var created = await api.PostAsJsonAsync(new Uri("/api/regulatory-cases", UriKind.Relative),
            new { kind = CaseKinds.ActivelyExploitedVulnerability, vulnerabilityReportId = reportId });
        created.EnsureSuccessStatusCode();
        var caseId = (await created.Content.ReadFromJsonAsync<CaseDto>(Json))!.Case.Id;

        var browser = await SignInAsync("dana", "security-team");

        var dashboard = await browser.GetAsync(new Uri("/staff", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, dashboard.StatusCode);
        Assert.True(dashboard.Headers.CacheControl!.NoStore);
        Assert.Contains("form-action 'self' https://idp.example.test;", dashboard.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        var html = await dashboard.Content.ReadAsStringAsync();
        Assert.Contains("SQL injection in login", html, StringComparison.Ordinal);
        Assert.Contains("1 open, 1 marked as actively exploited", html, StringComparison.Ordinal);
        Assert.Contains("dana", html, StringComparison.Ordinal);

        var update = await PostFormAsync(browser, $"/staff/reports/{reportId}", "update", new()
        {
            ["Form.Status"] = ReportStatuses.Accepted,
            ["Form.NoteToReporter"] = "Confirmed. Fix in 2.3.1.",
            ["Form.InternalNote"] = "Owner: web team",
        });
        Assert.Contains("id=\"report-status\">Confirmed; a fix is being prepared<", update, StringComparison.Ordinal);
        var report = await api.GetFromJsonAsync<ReportDto>(new Uri($"/api/reports/{reportId}", UriKind.Relative), Json);
        Assert.Equal("dana", report!.History[^1].Actor);

        var draft = await browser.GetStringAsync(new Uri($"/staff/cases/{caseId}?draft=early_warning", UriKind.Relative));
        Assert.Contains("Early warning: actively exploited vulnerability", draft, StringComparison.Ordinal);

        var submitted = await PostFormAsync(browser, $"/staff/cases/{caseId}", "submit", new()
        {
            ["Submission.Stage"] = ReportStages.EarlyWarning,
            ["Submission.Reference"] = "SRP-1",
        });
        Assert.Contains("SRP-1", submitted, StringComparison.Ordinal);
        var c = await api.GetFromJsonAsync<CaseDto>(new Uri($"/api/regulatory-cases/{caseId}", UriKind.Relative), Json);
        Assert.NotNull(c!.Case.EarlyWarningSubmittedAt);
        Assert.Equal("dana", c.History[^1].Actor);

        var signOutPage = await browser.GetStringAsync(new Uri("/staff", UriKind.Relative));
        var token = Match(signOutPage, "name=\"__RequestVerificationToken\" value=\"([^\"]+)\"");
        using var signOutForm = new FormUrlEncodedContent(new Dictionary<string, string> { ["__RequestVerificationToken"] = token });
        var signOut = await browser.PostAsync(new Uri("/staff/signout", UriKind.Relative), signOutForm);
        Assert.Equal(HttpStatusCode.Redirect, signOut.StatusCode);
        Assert.StartsWith(FakeOidcProvider.Issuer + "/logout", signOut.Headers.Location!.ToString(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync(new Uri("/staff", UriKind.Relative))).StatusCode);
    }

    [RequiresPostgresFact]
    public async Task ViewerCanReadButNotChange()
    {
        var reportId = await SeedReportAsync();
        var browser = await SignInAsync("eli", "engineering");

        var page = await browser.GetStringAsync(new Uri($"/staff/reports/{reportId}", UriKind.Relative));
        Assert.Contains("SQL injection in login", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Message to the reporter", page, StringComparison.Ordinal);

        // A hand-made POST is refused too: the page has no update form for a viewer (400), and the handler checks the role (403).
        var token = Match(page, "name=\"__RequestVerificationToken\" value=\"([^\"]+)\"");
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["_handler"] = "update",
            ["Form.Status"] = ReportStatuses.Rejected,
        });
        var post = await browser.PostAsync(new Uri($"/staff/reports/{reportId}", UriKind.Relative), form);
        Assert.True(post.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Forbidden, post.StatusCode.ToString());
        var report = await _server.CreateAuthorisedClient().GetFromJsonAsync<ReportDto>(new Uri($"/api/reports/{reportId}", UriKind.Relative), Json);
        Assert.Equal(ReportStatuses.Received, report!.Status);
    }

    [RequiresPostgresFact]
    public async Task PeopleWithoutARoleAreTurnedAway()
    {
        var browser = await SignInAsync("max", "marketing");
        var response = await browser.GetAsync(new Uri("/staff", UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("/staff/denied", response.Headers.Location!.PathAndQuery, StringComparison.Ordinal);
    }

    [RequiresPostgresFact]
    public async Task ViewerBrowsesFindingsAndTriagerTriagesThem()
    {
        var api = _server.CreateAuthorisedClient();
        var upload = await api.PostAsJsonAsync(new Uri("/api/scans", UriKind.Relative), new
        {
            project = "shop",
            branch = "main",
            commit = "abc",
            sarif = ServerApiTests.Sarif(
                ("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High),
                ("clang-tidy", "core.NullDereference", "src/b.cpp", 3, Severity.Medium)),
        });
        Assert.Equal(HttpStatusCode.Created, upload.StatusCode);
        var projectId = (await upload.Content.ReadFromJsonAsync<IngestionSummary>(Json))!.ProjectId;
        var findings = await api.GetFromJsonAsync<List<FindingDto>>(new Uri($"/api/projects/{projectId}/findings", UriKind.Relative), Json);
        var high = Assert.Single(findings!, f => f.Severity == "high");
        var medium = Assert.Single(findings!, f => f.Engine == "clang-tidy");

        var viewer = await SignInAsync("eli", "engineering");
        var open = await viewer.GetStringAsync(new Uri("/staff/findings", UriKind.Relative));
        Assert.Contains("nullPointer in src/a.cpp", open, StringComparison.Ordinal);
        Assert.Contains("core.NullDereference in src/b.cpp", open, StringComparison.Ordinal);

        var highOnly = await viewer.GetStringAsync(new Uri("/staff/findings?severity=high", UriKind.Relative));
        Assert.Contains("nullPointer in src/a.cpp", highOnly, StringComparison.Ordinal);
        Assert.DoesNotContain("core.NullDereference in src/b.cpp", highOnly, StringComparison.Ordinal);

        var tidy = await viewer.GetStringAsync(new Uri("/staff/findings?engine=clang-tidy", UriKind.Relative));
        Assert.Contains("core.NullDereference in src/b.cpp", tidy, StringComparison.Ordinal);
        Assert.DoesNotContain("nullPointer in src/a.cpp", tidy, StringComparison.Ordinal);

        var project = await viewer.GetStringAsync(new Uri($"/staff/findings?project={projectId}&state=open", UriKind.Relative));
        Assert.Contains("shop", project, StringComparison.Ordinal);
        Assert.Contains("nullPointer in src/a.cpp", project, StringComparison.Ordinal);

        var confirmed = await viewer.GetStringAsync(new Uri("/staff/findings?state=confirmed", UriKind.Relative));
        Assert.Contains("No findings match these filters.", confirmed, StringComparison.Ordinal);

        var page = await viewer.GetStringAsync(new Uri($"/staff/findings/{high.Id}", UriKind.Relative));
        Assert.Contains("nullPointer in src/a.cpp", page, StringComparison.Ordinal);
        Assert.Contains("id=\"finding-introduced\">abc<", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Save triage", page, StringComparison.Ordinal);
        var viewerToken = Match(page, "name=\"__RequestVerificationToken\" value=\"([^\"]+)\"");
        using var refused = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = viewerToken,
            ["_handler"] = "triage",
            ["Form.State"] = FindingStates.Confirmed,
        });
        var denied = await viewer.PostAsync(new Uri($"/staff/findings/{high.Id}", UriKind.Relative), refused);
        Assert.True(denied.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Forbidden, denied.StatusCode.ToString());
        Assert.Equal(FindingStates.New, (await api.GetFromJsonAsync<FindingDto>(new Uri($"/api/findings/{high.Id}", UriKind.Relative), Json))!.State);

        var triager = await SignInAsync("dana", "security-team");
        var triagePages = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => triager.GetAsync(new Uri($"/staff/findings/{high.Id}", UriKind.Relative))));
        try
        {
            Assert.All(triagePages, response => Assert.Equal(HttpStatusCode.OK, response.StatusCode));
            var triagePage = await triagePages[0].Content.ReadAsStringAsync();
            Assert.Contains("Save triage", triagePage, StringComparison.Ordinal);
        }
        finally
        {
            foreach (var response in triagePages)
            {
                response.Dispose();
            }
        }

        var missingReason = await PostFormRawAsync(triager, $"/staff/findings/{high.Id}", "triage", new()
        {
            ["Form.State"] = FindingStates.FalsePositive,
        });
        Assert.Equal(HttpStatusCode.BadRequest, missingReason.StatusCode);
        Assert.Contains("A reason is required", await missingReason.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        var saved = await PostFormAsync(triager, $"/staff/findings/{high.Id}", "triage", new()
        {
            ["Form.State"] = FindingStates.FalsePositive,
            ["Form.Reason"] = "The pointer is checked before use.",
        });
        Assert.Contains("id=\"finding-state\">false_positive<", saved, StringComparison.Ordinal);
        Assert.Contains("dana", saved, StringComparison.Ordinal);
        Assert.Contains("The pointer is checked before use.", saved, StringComparison.Ordinal);

        var updated = await api.GetFromJsonAsync<FindingDto>(new Uri($"/api/findings/{high.Id}", UriKind.Relative), Json);
        Assert.Equal(FindingStates.FalsePositive, updated!.State);
        var history = await api.GetFromJsonAsync<List<TriageEventDto>>(new Uri($"/api/findings/{high.Id}/history", UriKind.Relative), Json);
        Assert.Equal("dana", history![^1].Actor);
        Assert.Equal(FindingStates.FalsePositive, history[^1].ToState);

        var stillOpen = await triager.GetStringAsync(new Uri("/staff/findings?state=false_positive", UriKind.Relative));
        Assert.Contains("nullPointer in src/a.cpp", stillOpen, StringComparison.Ordinal);
        Assert.DoesNotContain("core.NullDereference in src/b.cpp", stillOpen, StringComparison.Ordinal);
        Assert.Equal(FindingStates.New, (await api.GetFromJsonAsync<FindingDto>(new Uri($"/api/findings/{medium.Id}", UriKind.Relative), Json))!.State);
    }

    [RequiresPostgresFact]
    public async Task TriagerStartsAReportingClockCaseFromAReport()
    {
        var reportId = await SeedReportAsync();
        var viewer = await SignInAsync("eli", "engineering");
        var viewerPage = await viewer.GetStringAsync(new Uri($"/staff/reports/{reportId}", UriKind.Relative));
        Assert.DoesNotContain("Start reporting-clock case", viewerPage, StringComparison.Ordinal);

        var triager = await SignInAsync("dana", "security-team");
        var page = await triager.GetStringAsync(new Uri($"/staff/reports/{reportId}", UriKind.Relative));
        var token = Match(page, "name=\"__RequestVerificationToken\" value=\"([^\"]+)\"");
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["_handler"] = "start-case",
            ["CaseForm.Kind"] = CaseKinds.ActivelyExploitedVulnerability,
            ["CaseForm.Regime"] = Regimes.Cra,
        });
        var started = await triager.PostAsync(new Uri($"/staff/reports/{reportId}", UriKind.Relative), form);
        Assert.Equal(HttpStatusCode.Redirect, started.StatusCode);
        var location = started.Headers.Location!.OriginalString;
        Assert.StartsWith("/staff/cases/", location, StringComparison.Ordinal);

        var casePage = await triager.GetStringAsync(new Uri(location, UriKind.Relative));
        Assert.Contains("SQL injection in login", casePage, StringComparison.Ordinal);
        Assert.Contains("dana", casePage, StringComparison.Ordinal);

        var caseId = Guid.Parse(location["/staff/cases/".Length..]);
        var dto = await _server.CreateAuthorisedClient().GetFromJsonAsync<CaseDto>(new Uri($"/api/regulatory-cases/{caseId}", UriKind.Relative), Json);
        Assert.Equal(reportId, dto!.Case.VulnerabilityReportId);
        Assert.Equal("Example Shop", dto.Case.ProductName);
        Assert.Equal("dana", dto.History[^1].Actor);

        var linked = await triager.GetStringAsync(new Uri($"/staff/reports/{reportId}", UriKind.Relative));
        Assert.Contains("SQL injection in login", linked, StringComparison.Ordinal);
        Assert.Contains($"staff/cases/{caseId}", linked, StringComparison.Ordinal);
    }

    [RequiresPostgresFact]
    public async Task ViewerCanSearchComponents()
    {
        var api = _server.CreateAuthorisedClient();
        const string sbom = """{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","group":"org.apache.logging.log4j","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1","licenses":[{"license":{"id":"Apache-2.0"}}]}]}""";
        var upload = await api.PostAsJsonAsync(new Uri("/api/scans", UriKind.Relative), new
        {
            project = "shop",
            branch = "main",
            commit = "abc",
            sarif = ServerApiTests.Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)),
            sbom,
        });
        Assert.Equal(HttpStatusCode.Created, upload.StatusCode);

        var browser = await SignInAsync("eli", "engineering");
        var page = await browser.GetStringAsync(new Uri("/staff/components?purl=" + Uri.EscapeDataString("pkg:maven/org.apache.logging.log4j/log4j-core@>=2.0.0,<2.15.0"), UriKind.Relative));
        Assert.Contains("shop", page, StringComparison.Ordinal);
        Assert.Contains("log4j-core", page, StringComparison.Ordinal);
        Assert.Contains("2.14.1", page, StringComparison.Ordinal);

        var miss = await browser.GetStringAsync(new Uri("/staff/components?purl=" + Uri.EscapeDataString("pkg:npm/lodash"), UriKind.Relative));
        Assert.Contains("No project uses a matching component.", miss, StringComparison.Ordinal);
    }

    [RequiresPostgresFact]
    public async Task ApiKeyRolesLimitWhatKeysCanDo()
    {
        var viewer = _server.CreateClient();
        viewer.DefaultRequestHeaders.Add("X-Api-Key", ViewerKey);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(new Uri("/api/projects", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await viewer.PostAsJsonAsync(new Uri("/api/projects", UriKind.Relative), new { name = "nope" })).StatusCode);

        var triager = _server.CreateClient();
        triager.DefaultRequestHeaders.Add("X-Api-Key", TriagerKey);
        var created = await triager.PostAsJsonAsync(new Uri("/api/projects", UriKind.Relative), new { name = "shop" });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var id = (await created.Content.ReadFromJsonAsync<JsonElement>(Json)).GetProperty("id").GetGuid();
        var settings = new { project = "SHOP", minSeverity = "high" };
        Assert.Equal(HttpStatusCode.Forbidden,
            (await triager.PutAsJsonAsync(new Uri($"/api/projects/{id}/youtrack", UriKind.Relative), settings)).StatusCode);
        Assert.Equal(HttpStatusCode.OK,
            (await _server.CreateAuthorisedClient().PutAsJsonAsync(new Uri($"/api/projects/{id}/youtrack", UriKind.Relative), settings)).StatusCode);

        // A staff cookie is not an API credential, but staff can see project metrics and download the evidence pack.
        var browser = await SignInAsync("dana", "security-team");
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync(new Uri("/api/projects", UriKind.Relative))).StatusCode);
        Assert.Contains("Download evidence pack", await browser.GetStringAsync(new Uri($"/staff/projects/{id}", UriKind.Relative)), StringComparison.Ordinal);
        var pack = await browser.GetAsync(new Uri($"/staff/projects/{id}/evidence-pack", UriKind.Relative));
        Assert.Equal("application/zip", pack.Content.Headers.ContentType!.MediaType);
        Assert.Equal(HttpStatusCode.Redirect, (await _server.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false })
            .GetAsync(new Uri($"/staff/projects/{id}/evidence-pack", UriKind.Relative))).StatusCode);
    }

    [RequiresPostgresFact]
    public async Task WithoutOidcTheStaffAreaExplainsHowToSetItUp()
    {
        await using var plain = new ServerFixture
        {
            Configure = b =>
            {
                b.UseSetting("MrSecScan:YouTrack:SyncIntervalMinutes", "0");
                b.UseSetting("MrSecScan:RiskExpiry:CheckIntervalMinutes", "0");
                b.UseSetting("MrSecScan:ReportingClock:CheckIntervalMinutes", "0");
            },
        };
        var client = plain.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var response = await client.GetAsync(new Uri("/staff", UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("/staff/signin", response.Headers.Location!.PathAndQuery, StringComparison.Ordinal);
        Assert.Contains("not set up", await client.GetStringAsync(new Uri("/staff/signin", UriKind.Relative)), StringComparison.Ordinal);
    }

    /// <summary>Runs the authorization code flow against the fake provider and returns a client holding the staff cookie.</summary>
    private async Task<HttpClient> SignInAsync(string user, params string[] groups)
    {
        var client = _server.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, BaseAddress = new Uri("https://localhost") });
        var challenge = await client.GetAsync(new Uri("/staff", UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
        var authorize = challenge.Headers.Location!;
        Assert.StartsWith(FakeOidcProvider.Issuer + "/authorize", authorize.ToString(), StringComparison.Ordinal);
        var query = HttpUtility.ParseQueryString(authorize.Query);
        Assert.Equal("S256", query["code_challenge_method"]);
        Assert.Equal("https://localhost/staff/signin-oidc", query["redirect_uri"]);

        var code = _idp.Approve(query["nonce"]!, user, groups);
        var callback = await client.GetAsync(new Uri($"/staff/signin-oidc?code={code}&state={Uri.EscapeDataString(query["state"]!)}", UriKind.Relative));
        Assert.True(callback.StatusCode == HttpStatusCode.Redirect, $"Callback returned {callback.StatusCode}: {await callback.Content.ReadAsStringAsync()}");
        Assert.Equal("/staff", callback.Headers.Location!.OriginalString);
        return client;
    }

    private async Task<Guid> SeedReportAsync()
    {
        using var scope = _server.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<ReportService>().SubmitAsync(
            new NewReport("SQL injection in login", "The username field is injectable and attackers are using it now.", "Example Shop", "2.3",
                "critical", true, null, null, null), default);
        var reports = await _server.CreateAuthorisedClient().GetFromJsonAsync<List<ReportSummaryDto>>(new Uri("/api/reports", UriKind.Relative), Json);
        return Assert.Single(reports!).Id;
    }

    private static async Task<string> PostFormAsync(HttpClient client, string path, string formName, Dictionary<string, string> fields)
    {
        var response = await PostFormRawAsync(client, path, formName, fields);
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{response.StatusCode}: {body}");
        return WebUtility.HtmlDecode(body);
    }

    private static async Task<HttpResponseMessage> PostFormRawAsync(HttpClient client, string path, string formName, Dictionary<string, string> fields)
    {
        var page = await client.GetStringAsync(new Uri(path, UriKind.Relative));
        fields["__RequestVerificationToken"] = Match(page, "name=\"__RequestVerificationToken\" value=\"([^\"]+)\"");
        fields["_handler"] = formName;
        using var content = new FormUrlEncodedContent(fields);
        return await client.PostAsync(new Uri(path, UriKind.Relative), content);
    }

    private static string Match(string html, string pattern)
    {
        var match = Regex.Match(html, pattern);
        Assert.True(match.Success, $"'{pattern}' not found");
        return WebUtility.HtmlDecode(match.Groups[1].Value);
    }

    private static string Sha(string key) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
}
