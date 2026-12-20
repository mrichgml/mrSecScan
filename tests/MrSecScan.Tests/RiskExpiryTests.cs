using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using MrSecScan.Core.Model;
using MrSecScan.Server.Api;
using MrSecScan.Server.Integrations.YouTrack;
using MrSecScan.Server.Notifications;
using MrSecScan.Server.RiskExpiry;

namespace MrSecScan.Tests;

/// <summary>A clock the test can move forward.</summary>
internal sealed class TestClock(DateTimeOffset start) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = start;

    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>Records webhook posts; can be told to fail.</summary>
internal sealed class FakeWebhook : HttpMessageHandler
{
    public List<JsonNode> Events { get; } = [];

    public bool Fail { get; set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (Fail)
        {
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        }

        Assert.Equal("https://hooks.example.invalid/mrsecscan", request.RequestUri!.ToString());
        Events.Add(JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!);
        return new HttpResponseMessage(HttpStatusCode.OK);
    }
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class RiskExpiryTests : IAsyncLifetime
{
    private static readonly DateTimeOffset Start = new(2027, 3, 1, 9, 0, 0, TimeSpan.Zero);
    private readonly TestClock _clock = new(Start);
    private readonly FakeWebhook _webhook = new();
    private readonly FakeYouTrack _youTrack = new();
    private readonly ServerFixture _server;

    public RiskExpiryTests()
    {
        _server = new ServerFixture
        {
            Configure = builder =>
            {
                builder.UseSetting("MrSecScan:RiskExpiry:CheckIntervalMinutes", "0");
                builder.UseSetting("MrSecScan:RiskExpiry:WarnDaysBefore", "14");
                builder.UseSetting("MrSecScan:Notifications:WebhookUrl", "https://hooks.example.invalid/mrsecscan");
                builder.UseSetting("MrSecScan:YouTrack:BaseUrl", "https://youtrack.example.invalid/");
                builder.UseSetting("MrSecScan:YouTrack:Token", FakeYouTrack.Token);
                builder.UseSetting("MrSecScan:YouTrack:SyncIntervalMinutes", "0");
                builder.ConfigureTestServices(services =>
                {
                    services.AddSingleton<TimeProvider>(_clock);
                    services.AddHttpClient<WebhookNotifier>().ConfigurePrimaryHttpMessageHandler(() => _webhook);
                    services.AddHttpClient<YouTrackClient>().ConfigurePrimaryHttpMessageHandler(() => _youTrack);
                });
            },
        };
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        await _server.DisposeAsync();
        _webhook.Dispose();
        _youTrack.Dispose();
    }

    private static async Task<RiskExpiryResult> CheckAsync(HttpClient client)
    {
        var response = await client.PostAsync(new Uri("/api/accepted-risks/check", UriKind.Relative), null);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<RiskExpiryResult>())!;
    }

    private static async Task<(Guid ProjectId, FindingDto Finding)> AcceptRiskAsync(HttpClient client, int days, bool youTrack = false)
    {
        var scan = await ServerApiTests.UploadAsync(client, ServerApiTests.Sarif(("cppcheck", "nullPointer", "src/b.cpp", 5, Severity.High)));
        if (youTrack)
        {
            Assert.Equal(HttpStatusCode.OK, (await client.PutAsJsonAsync($"/api/projects/{scan.ProjectId}/youtrack", new YouTrackSettingsRequest("SEC", "high"))).StatusCode);
            await client.PostAsync(new Uri($"/api/projects/{scan.ProjectId}/youtrack/sync", UriKind.Relative), null);
        }

        var finding = (await ServerApiTests.FindingsAsync(client, scan.ProjectId)).Single();
        var triage = await client.PostAsJsonAsync($"/api/findings/{finding.Id}/triage",
            new TriageRequest("accepted_risk", "Compensating control: input is validated upstream", DateOnly.FromDateTime(Start.UtcDateTime).AddDays(days)));
        Assert.Equal(HttpStatusCode.OK, triage.StatusCode);
        return (scan.ProjectId, (await triage.Content.ReadFromJsonAsync<FindingDto>())!);
    }

    [RequiresPostgresFact]
    public async Task Warns_once_before_expiry_then_reopens_with_an_audit_entry()
    {
        using var client = _server.CreateAuthorisedClient();
        var (_, finding) = await AcceptRiskAsync(client, days: 20);

        Assert.Equal(new RiskExpiryResult(0, 0, []), await CheckAsync(client) with { Errors = [] });
        Assert.Empty(_webhook.Events);

        _clock.Now = Start.AddDays(10); // 10 days left, inside the 14-day window
        Assert.Equal(1, (await CheckAsync(client)).Warned);
        Assert.Equal("accepted_risk.expiring", _webhook.Events.Single()["event"]!.GetValue<string>());
        Assert.Contains("expires in 10 days", _webhook.Events.Single()["text"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.Equal(0, (await CheckAsync(client)).Warned); // only once per expiry date

        var soon = await client.GetFromJsonAsync<List<FindingDto>>("/api/accepted-risks?expiringWithinDays=14");
        Assert.Equal(finding.Id, soon!.Single().Id);

        _clock.Now = Start.AddDays(20); // expiry day
        var expired = await CheckAsync(client);
        Assert.Equal(1, expired.Expired);
        Assert.Equal("accepted_risk.expired", _webhook.Events.Last()["event"]!.GetValue<string>());

        var after = await client.GetFromJsonAsync<FindingDto>($"/api/findings/{finding.Id}");
        Assert.Equal("confirmed", after!.State);
        Assert.Null(after.AcceptedRiskExpires);
        Assert.Contains("input is validated upstream", after.StateReason, StringComparison.Ordinal);
        var history = await client.GetFromJsonAsync<List<TriageEventDto>>($"/api/findings/{finding.Id}/history");
        var last = history!.Last();
        Assert.Equal(("accepted_risk", "confirmed", "mrsecscan"), (last.FromState, last.ToState, last.Actor));
        Assert.Empty((await client.GetFromJsonAsync<List<FindingDto>>("/api/accepted-risks"))!);
        Assert.Equal(new RiskExpiryResult(0, 0, []), await CheckAsync(client) with { Errors = [] });
    }

    [RequiresPostgresFact]
    public async Task A_failed_warning_is_retried()
    {
        using var client = _server.CreateAuthorisedClient();
        await AcceptRiskAsync(client, days: 5);
        _webhook.Fail = true;
        var failed = await CheckAsync(client);
        Assert.Equal(0, failed.Warned);
        Assert.Single(failed.Errors);

        _webhook.Fail = false;
        Assert.Equal(1, (await CheckAsync(client)).Warned);
    }

    [RequiresPostgresFact]
    public async Task Tells_youtrack_at_the_next_sync()
    {
        using var client = _server.CreateAuthorisedClient();
        var (projectId, finding) = await AcceptRiskAsync(client, days: 7, youTrack: true);
        Assert.Equal("SEC-1", finding.YouTrackIssueId);

        await CheckAsync(client);
        await client.PostAsync(new Uri($"/api/projects/{projectId}/youtrack/sync", UriKind.Relative), null);
        Assert.Contains(_youTrack.Comments, c => c.Issue == "SEC-1" && c.Text.Contains("expires on 2027-03-08", StringComparison.Ordinal));

        _clock.Now = Start.AddDays(8);
        await CheckAsync(client);
        await client.PostAsync(new Uri($"/api/projects/{projectId}/youtrack/sync", UriKind.Relative), null);
        Assert.Contains(_youTrack.Commands, c => c.Issue == "SEC-1" && c.Command == "State Reopened" && c.Comment!.Contains("expired", StringComparison.Ordinal));

        var commands = _youTrack.Commands.Count;
        await client.PostAsync(new Uri($"/api/projects/{projectId}/youtrack/sync", UriKind.Relative), null);
        Assert.Equal(commands, _youTrack.Commands.Count); // sent once
    }
}
