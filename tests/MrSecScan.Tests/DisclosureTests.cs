using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using MrSecScan.Server.Disclosure;
using MrSecScan.Server.Notifications;

namespace MrSecScan.Tests;

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed partial class DisclosureTests : IAsyncLifetime
{
    private static readonly DateTimeOffset Start = new(2027, 3, 1, 9, 0, 0, TimeSpan.Zero);
    private readonly TestClock _clock = new(Start);
    private readonly FakeWebhook _webhook = new();
    private readonly ServerFixture _server;

    public DisclosureTests()
    {
        _server = new ServerFixture
        {
            Configure = builder =>
            {
                builder.UseSetting("MrSecScan:Portal:PublicUrl", "https://security.example.com");
                builder.UseSetting("MrSecScan:Portal:OrganisationName", "Example Ltd");
                builder.UseSetting("MrSecScan:Portal:ContactEmail", "security@example.com");
                builder.UseSetting("MrSecScan:Portal:ReportsPerHourPerAddress", "3");
                builder.UseSetting("MrSecScan:Notifications:WebhookUrl", "https://hooks.example.invalid/mrsecscan");
                builder.UseSetting("MrSecScan:YouTrack:SyncIntervalMinutes", "0");
                builder.UseSetting("MrSecScan:RiskExpiry:CheckIntervalMinutes", "0");
                builder.ConfigureTestServices(services =>
                {
                    services.AddSingleton<TimeProvider>(_clock);
                    services.AddHttpClient<WebhookNotifier>().ConfigurePrimaryHttpMessageHandler(() => _webhook);
                });
            },
        };
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync() => await _server.DisposeAsync().ConfigureAwait(false);

    [Fact]
    public void SecurityTxtFollowsRfc9116()
    {
        var text = SecurityTxt.Build(new PortalOptions
        {
            PublicUrl = "https://security.example.com/",
            ContactEmail = "security@example.com",
            EncryptionKeyUrl = "https://security.example.com/pgp.asc",
            SecurityTxtExpiresDays = 180,
        }, Start)!;

        Assert.Contains("Contact: https://security.example.com/security/report\n", text, StringComparison.Ordinal);
        Assert.Contains("Contact: mailto:security@example.com\n", text, StringComparison.Ordinal);
        Assert.Contains("Expires: 2027-08-28T09:00:00Z\n", text, StringComparison.Ordinal);
        Assert.Contains("Encryption: https://security.example.com/pgp.asc\n", text, StringComparison.Ordinal);
        Assert.Contains("Policy: https://security.example.com/security/policy\n", text, StringComparison.Ordinal);
        Assert.Contains("Canonical: https://security.example.com/.well-known/security.txt\n", text, StringComparison.Ordinal);
        Assert.Contains("CSAF: https://security.example.com/.well-known/csaf/provider-metadata.json\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public void SecurityTxtNeedsAnHttpsPublicUrl()
    {
        Assert.Null(SecurityTxt.Build(new PortalOptions(), Start));
        Assert.Null(SecurityTxt.Build(new PortalOptions { PublicUrl = "http://security.example.com" }, Start));
    }

    [RequiresPostgresFact]
    public async Task PublicPagesAreServedWithStrictHeaders()
    {
        var client = _server.CreateClient();

        var security = await client.GetAsync(new Uri("/.well-known/security.txt", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, security.StatusCode);
        var securityText = await security.Content.ReadAsStringAsync();
        Assert.Contains("Contact: https://security.example.com/security/report", securityText, StringComparison.Ordinal);
        Assert.Contains("CSAF: https://security.example.com/.well-known/csaf/provider-metadata.json", securityText, StringComparison.Ordinal);
        var metadata = await client.GetAsync(new Uri("/.well-known/csaf/provider-metadata.json", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, metadata.StatusCode);
        Assert.Contains("\"role\": \"csaf_provider\"", await metadata.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        foreach (var path in new[] { "/", "/security/report", "/security/report/status", "/security/policy" })
        {
            var page = await client.GetAsync(new Uri(path, UriKind.Relative));
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            Assert.StartsWith("default-src 'none'", page.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
            Assert.Equal("DENY", page.Headers.GetValues("X-Frame-Options").Single());
            Assert.Equal("no-referrer", page.Headers.GetValues("Referrer-Policy").Single());
            Assert.DoesNotContain("<script", await page.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);
        }

        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync(new Uri("/no-such-page", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(new Uri("/api/reports", UriKind.Relative))).StatusCode);
    }

    [RequiresPostgresFact]
    public async Task ReporterSubmitsAndChecksStatusWhileTheTeamTriages()
    {
        var client = _server.CreateClient();
        var receipt = await SubmitAsync(client, new()
        {
            ["Form.Title"] = "SQL injection in search",
            ["Form.AffectedProduct"] = "Example Shop",
            ["Form.Description"] = "The q parameter of /search is concatenated into SQL and returns all rows.",
            ["Form.Severity"] = "high",
            ["Form.ActivelyExploited"] = "true",
            ["Form.ReporterEmail"] = "finder@example.org",
        });
        var trackingId = Match(receipt, "id=\"tracking-id\">([^<]+)<");
        var token = Match(receipt, "id=\"access-token\">([^<]+)<");
        Assert.Matches("^VR-[A-Z2-9]{8}$", trackingId);

        Assert.Equal("Received, not yet reviewed", Match(await StatusAsync(client, trackingId, token), "id=\"status\">([^<]+)<"));
        var wrong = await StatusAsync(client, trackingId, token + "x");
        Assert.Contains("No report matches", wrong, StringComparison.Ordinal);
        Assert.DoesNotContain("id=\"status\"", wrong, StringComparison.Ordinal);

        var webhook = Assert.Single(_webhook.Events);
        Assert.Equal("vulnerability_report.received", webhook["event"]!.GetValue<string>());

        var team = _server.CreateAuthorisedClient();
        var list = await team.GetFromJsonAsync<List<ReportSummaryDto>>(new Uri("/api/reports?status=open", UriKind.Relative));
        var summary = Assert.Single(list!);
        Assert.True(summary.ReportedActivelyExploited);
        Assert.Equal("high", summary.ReporterSeverity);

        var bad = await team.PostAsJsonAsync(new Uri($"/api/reports/{summary.Id}", UriKind.Relative), new ReportUpdateRequest("bogus", null, null, null));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

        _clock.Now = Start.AddDays(1);
        var update = await team.PostAsJsonAsync(new Uri($"/api/reports/{summary.Id}", UriKind.Relative),
            new ReportUpdateRequest(ReportStatuses.Accepted, "Confirmed, fix planned for 2.4.1.", "Owner: web team", null));
        update.EnsureSuccessStatusCode();
        var detail = (await update.Content.ReadFromJsonAsync<ReportDto>())!;
        Assert.Equal(ReportStatuses.Accepted, detail.Status);
        Assert.Equal("finder@example.org", detail.ReporterEmail);
        Assert.Equal(2, detail.History.Count);
        Assert.Equal("ci-bot", detail.History[1].Actor);
        Assert.Equal("Owner: web team", detail.History[1].InternalNote);

        var status = await StatusAsync(client, trackingId, token);
        Assert.Contains("Confirmed, fix planned for 2.4.1.", status, StringComparison.Ordinal);
        Assert.DoesNotContain("Owner: web team", status, StringComparison.Ordinal);
    }

    [RequiresPostgresFact]
    public async Task InvalidReportsAreRejectedAndNothingIsStored()
    {
        var client = _server.CreateClient();
        var page = await SubmitAsync(client, new()
        {
            ["Form.Title"] = "XSS",
            ["Form.AffectedProduct"] = "Example Shop",
            ["Form.Description"] = "too short",
            ["Form.ReporterEmail"] = "not-an-email",
        });

        Assert.Contains("at least 30 characters", page, StringComparison.Ordinal);
        Assert.Contains("valid email address", page, StringComparison.Ordinal);
        Assert.DoesNotContain("tracking-id", page, StringComparison.Ordinal);
        Assert.Empty((await _server.CreateAuthorisedClient().GetFromJsonAsync<List<ReportSummaryDto>>(new Uri("/api/reports", UriKind.Relative)))!);
    }

    [RequiresPostgresFact]
    public async Task HoneypotAndRateLimitStopBots()
    {
        var client = _server.CreateClient();
        Dictionary<string, string> Valid(string title) => new()
        {
            ["Form.Title"] = title,
            ["Form.AffectedProduct"] = "Example Shop",
            ["Form.Description"] = "A long enough description of a real problem in the product.",
        };

        var bot = Valid("Spam spam spam");
        bot["Form.Website"] = "https://spam.example";
        Assert.Contains("id=\"tracking-id\">VR-XXXXXXXX<", await SubmitAsync(client, bot), StringComparison.Ordinal);

        for (var i = 0; i < 3; i++)
        {
            Assert.Contains("id=\"tracking-id\"", await SubmitAsync(client, Valid($"Report number {i}")), StringComparison.Ordinal);
        }

        var limited = await SubmitAsync(client, Valid("One report too many"), HttpStatusCode.TooManyRequests);
        Assert.Contains("Too many reports", limited, StringComparison.Ordinal);

        var stored = await _server.CreateAuthorisedClient().GetFromJsonAsync<List<ReportSummaryDto>>(new Uri("/api/reports", UriKind.Relative));
        Assert.Equal(3, stored!.Count);
        Assert.DoesNotContain(stored, r => r.Title.StartsWith("Spam", StringComparison.Ordinal));
    }

    private static async Task<string> SubmitAsync(HttpClient client, Dictionary<string, string> fields, HttpStatusCode expected = HttpStatusCode.OK)
        => await PostFormAsync(client, "/security/report", "report", fields, expected);

    private static async Task<string> StatusAsync(HttpClient client, string trackingId, string token)
        => await PostFormAsync(client, "/security/report/status", "status",
            new() { ["Form.TrackingId"] = trackingId, ["Form.AccessToken"] = token }, HttpStatusCode.OK);

    private static async Task<string> PostFormAsync(HttpClient client, string path, string formName, Dictionary<string, string> fields, HttpStatusCode expected)
    {
        var form = await client.GetStringAsync(new Uri(path, UriKind.Relative));
        fields["__RequestVerificationToken"] = Match(form, "name=\"__RequestVerificationToken\" value=\"([^\"]+)\"");
        fields["_handler"] = formName;
        using var content = new FormUrlEncodedContent(fields);
        var response = await client.PostAsync(new Uri(path, UriKind.Relative), content);
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == expected, $"{response.StatusCode}: {body}");
        return body;
    }

    private static string Match(string html, string pattern)
    {
        var match = Regex.Match(html, pattern);
        Assert.True(match.Success, $"'{pattern}' not found");
        return WebUtility.HtmlDecode(match.Groups[1].Value);
    }
}
