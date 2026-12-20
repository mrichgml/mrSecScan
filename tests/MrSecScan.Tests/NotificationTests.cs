using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using MrSecScan.Core.Model;
using MrSecScan.Server.Api;
using MrSecScan.Server.Notifications;
using MrSecScan.Server.RiskExpiry;

namespace MrSecScan.Tests;

/// <summary>Records webhook posts to any URL.</summary>
internal sealed class RecordingWebhook : HttpMessageHandler
{
    public List<(string Url, JsonNode Body)> Posts { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Posts.Add((request.RequestUri!.ToString(), JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!));
        return new HttpResponseMessage(HttpStatusCode.OK);
    }
}

/// <summary>Records notification email instead of talking to SMTP.</summary>
internal sealed class FakeEmailSender : IEmailSender
{
    public List<(string Subject, string Body)> Messages { get; } = [];

    public Task SendAsync(string subject, string body, CancellationToken cancellationToken)
    {
        Messages.Add((subject, body));
        return Task.CompletedTask;
    }
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class NotificationTests : IAsyncLifetime
{
    private static readonly DateTimeOffset Start = new(2027, 3, 1, 9, 0, 0, TimeSpan.Zero);
    private readonly TestClock _clock = new(Start);
    private readonly RecordingWebhook _webhook = new();
    private readonly FakeEmailSender _email = new();
    private readonly ServerFixture _server;

    public NotificationTests()
    {
        _server = new ServerFixture
        {
            Configure = builder =>
            {
                builder.UseSetting("MrSecScan:RiskExpiry:CheckIntervalMinutes", "0");
                builder.UseSetting("MrSecScan:RiskExpiry:WarnDaysBefore", "14");
                builder.UseSetting("MrSecScan:Notifications:WebhookUrl", "https://hooks.example.invalid/global");
                builder.UseSetting("MrSecScan:Notifications:DigestCheckIntervalMinutes", "0");
                builder.UseSetting("MrSecScan:Notifications:Smtp:Host", "smtp.example.invalid");
                builder.UseSetting("MrSecScan:Notifications:Smtp:From", "mrsecscan@example.invalid");
                builder.UseSetting("MrSecScan:Notifications:Smtp:To:0", "security@example.invalid");
                builder.UseSetting("MrSecScan:YouTrack:SyncIntervalMinutes", "0");
                builder.ConfigureTestServices(services =>
                {
                    services.AddSingleton<TimeProvider>(_clock);
                    services.AddHttpClient<WebhookNotifier>().ConfigurePrimaryHttpMessageHandler(() => _webhook);
                    services.AddSingleton<IEmailSender>(_email);
                });
            },
        };
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        await _server.DisposeAsync();
        _webhook.Dispose();
    }

    [RequiresPostgresFact]
    public async Task FindingWarningGoesToEmailAndTheSlackWebhook()
    {
        using var client = _server.CreateAuthorisedClient();
        await WarnAsync(client, "shop");

        var post = Assert.Single(_webhook.Posts);
        Assert.Equal("https://hooks.example.invalid/global", post.Url);
        Assert.Equal("accepted_risk.expiring", post.Body["event"]!.GetValue<string>());
        var mail = Assert.Single(_email.Messages);
        Assert.Contains("accepted_risk.expiring", mail.Subject, StringComparison.Ordinal);
        Assert.Contains("expires in", mail.Body, StringComparison.Ordinal);
    }

    [RequiresPostgresFact]
    public async Task ProjectWebhookOverridesTheGlobalWebhook()
    {
        using var client = _server.CreateAuthorisedClient();
        var projectId = await WarnAsync(client, "shop", sendWarning: false);
        var settings = await client.PutAsJsonAsync($"/api/projects/{projectId}/notifications",
            new NotificationSettingsRequest("https://hooks.example.invalid/shop", "teams"));
        Assert.Equal(HttpStatusCode.OK, settings.StatusCode);
        var dto = await settings.Content.ReadFromJsonAsync<ProjectDto>();
        Assert.True(dto!.NotificationWebhookConfigured);
        Assert.Equal("teams", dto.NotificationWebhookFormat);

        await CheckAsync(client);

        var post = Assert.Single(_webhook.Posts);
        Assert.Equal("https://hooks.example.invalid/shop", post.Url);
        Assert.Equal("MessageCard", post.Body["@type"]!.GetValue<string>());
        Assert.Contains("expires in", post.Body["text"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.Single(_email.Messages);
    }

    [RequiresPostgresFact]
    public async Task DigestHoldsFindingMessagesUntilItIsSent()
    {
        using var digestServer = CreateDigestServer();
        await using (digestServer)
        {
            using var client = digestServer.CreateAuthorisedClient();
            await WarnAsync(client, "shop");
            Assert.Empty(_webhook.Posts);
            Assert.Empty(_email.Messages);

            var response = await client.PostAsync(new Uri("/api/notifications/digest", UriKind.Relative), null);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var body = await response.Content.ReadFromJsonAsync<JsonNode>();
            Assert.Equal(1, body!["sent"]!.GetValue<int>());

            var post = Assert.Single(_webhook.Posts);
            Assert.Equal("digest.daily", post.Body["event"]!.GetValue<string>());
            Assert.Contains("expires in", post.Body["text"]!.GetValue<string>(), StringComparison.Ordinal);
            Assert.Single(_email.Messages);
            Assert.Contains("Daily digest", _email.Messages[0].Body, StringComparison.Ordinal);

            var again = await client.PostAsync(new Uri("/api/notifications/digest", UriKind.Relative), null);
            Assert.Equal(0, (await again.Content.ReadFromJsonAsync<JsonNode>())!["sent"]!.GetValue<int>());
            Assert.Single(_webhook.Posts);
        }
    }

    private ServerFixture CreateDigestServer() => new()
    {
        Configure = builder =>
        {
            builder.UseSetting("MrSecScan:RiskExpiry:CheckIntervalMinutes", "0");
            builder.UseSetting("MrSecScan:RiskExpiry:WarnDaysBefore", "14");
            builder.UseSetting("MrSecScan:Notifications:WebhookUrl", "https://hooks.example.invalid/global");
            builder.UseSetting("MrSecScan:Notifications:Digest", "true");
            builder.UseSetting("MrSecScan:Notifications:DigestCheckIntervalMinutes", "0");
            builder.UseSetting("MrSecScan:Notifications:Smtp:Host", "smtp.example.invalid");
            builder.UseSetting("MrSecScan:Notifications:Smtp:From", "mrsecscan@example.invalid");
            builder.UseSetting("MrSecScan:Notifications:Smtp:To:0", "security@example.invalid");
            builder.UseSetting("MrSecScan:YouTrack:SyncIntervalMinutes", "0");
            builder.ConfigureTestServices(services =>
            {
                services.AddSingleton<TimeProvider>(_clock);
                services.AddHttpClient<WebhookNotifier>().ConfigurePrimaryHttpMessageHandler(() => _webhook);
                services.AddSingleton<IEmailSender>(_email);
            });
        },
    };

    private static async Task<Guid> WarnAsync(HttpClient client, string project, bool sendWarning = true)
    {
        var upload = await client.PostAsJsonAsync("/api/scans", new UploadScanRequest(
            project, "main", "abc", ServerApiTests.Sarif(("cppcheck", "nullPointer", "src/a.cpp", 10, Severity.High)), null));
        Assert.Equal(HttpStatusCode.Created, upload.StatusCode);
        var summary = (await upload.Content.ReadFromJsonAsync<MrSecScan.Server.Ingestion.IngestionSummary>())!;
        var finding = (await ServerApiTests.FindingsAsync(client, summary.ProjectId)).Single();
        var triage = await client.PostAsJsonAsync($"/api/findings/{finding.Id}/triage",
            new TriageRequest("accepted_risk", "Reviewed", DateOnly.FromDateTime(Start.UtcDateTime).AddDays(5)));
        Assert.Equal(HttpStatusCode.OK, triage.StatusCode);
        if (sendWarning)
        {
            await CheckAsync(client);
        }

        return summary.ProjectId;
    }

    private static async Task CheckAsync(HttpClient client)
    {
        var response = await client.PostAsync(new Uri("/api/accepted-risks/check", UriKind.Relative), null);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await response.Content.ReadFromJsonAsync<RiskExpiryResult>();
        Assert.Equal(1, result!.Warned);
    }
}
