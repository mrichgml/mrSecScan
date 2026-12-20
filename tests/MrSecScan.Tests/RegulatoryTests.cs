using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using MrSecScan.Server.Disclosure;
using MrSecScan.Server.Notifications;
using MrSecScan.Server.Regulatory;

namespace MrSecScan.Tests;

public sealed class ReportingClockTests
{
    private static readonly DateTimeOffset Aware = new(2027, 3, 1, 9, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Warn = TimeSpan.FromHours(6);

    private static RegulatoryCase Case(string kind) => new() { Kind = kind, Regime = Regimes.Cra, Title = "t", ProductName = "p", AwareAt = Aware };

    [Fact]
    public void VulnerabilityDeadlinesFollowArticle14()
    {
        var c = Case(CaseKinds.ActivelyExploitedVulnerability);
        Assert.Equal(Aware.AddHours(24), ReportingClock.DueAt(c, ReportStages.EarlyWarning));
        Assert.Equal(Aware.AddHours(72), ReportingClock.DueAt(c, ReportStages.Notification));
        Assert.Null(ReportingClock.DueAt(c, ReportStages.FinalReport));
        Assert.Equal(StageStates.NotStarted, ReportingClock.Evaluate(c, ReportStages.FinalReport, Aware, Warn).State);

        c.CorrectiveMeasureAvailableAt = Aware.AddDays(5);
        Assert.Equal(Aware.AddDays(19), ReportingClock.DueAt(c, ReportStages.FinalReport));
    }

    [Fact]
    public void IncidentFinalReportIsDueAMonthAfterTheNotification()
    {
        var c = Case(CaseKinds.SevereIncident);
        Assert.Null(ReportingClock.DueAt(c, ReportStages.FinalReport));
        c.NotificationSubmittedAt = new DateTimeOffset(2027, 1, 31, 12, 0, 0, TimeSpan.Zero);
        Assert.Equal(new DateTimeOffset(2027, 2, 28, 12, 0, 0, TimeSpan.Zero), ReportingClock.DueAt(c, ReportStages.FinalReport));
    }

    [Fact]
    public void StatesMoveFromPendingToDueSoonToOverdue()
    {
        var c = Case(CaseKinds.ActivelyExploitedVulnerability);
        Assert.Equal(StageStates.Pending, ReportingClock.Evaluate(c, ReportStages.EarlyWarning, Aware.AddHours(17), Warn).State);
        Assert.Equal(StageStates.DueSoon, ReportingClock.Evaluate(c, ReportStages.EarlyWarning, Aware.AddHours(18), Warn).State);
        Assert.Equal(StageStates.Overdue, ReportingClock.Evaluate(c, ReportStages.EarlyWarning, Aware.AddHours(24), Warn).State);

        c.EarlyWarningSubmittedAt = Aware.AddHours(25);
        Assert.Equal(StageStates.SubmittedLate, ReportingClock.Evaluate(c, ReportStages.EarlyWarning, Aware.AddHours(30), Warn).State);
        Assert.Equal(ReportStages.Notification, ReportingClock.Next(c, Aware.AddHours(30), Warn)!.Stage);
    }

    [Fact]
    public void DraftsMarkMissingInformation()
    {
        var c = Case(CaseKinds.ActivelyExploitedVulnerability);
        c.Details = "Heap overflow in the update parser, exploited via crafted packages.";
        var draft = RegulatoryDrafts.Build(c, ReportStages.Notification);
        Assert.Contains("Cyber Resilience Act (EU) 2024/2847, Article 14", draft, StringComparison.Ordinal);
        Assert.Contains("Vulnerability and exploitation details: Heap overflow", draft, StringComparison.Ordinal);
        Assert.Contains("Severity and impact (initial assessment): [to be completed]", draft, StringComparison.Ordinal);
        Assert.Contains("Deadline: 2027-03-04 09:00 UTC", draft, StringComparison.Ordinal);

        var notice = RegulatoryDrafts.Build(c, ReportStages.UsersInformed);
        Assert.Contains("is being actively exploited", notice, StringComparison.Ordinal);
    }
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class RegulatoryApiTests : IAsyncLifetime
{
    private static readonly DateTimeOffset Start = new(2027, 3, 1, 9, 0, 0, TimeSpan.Zero);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly TestClock _clock = new(Start);
    private readonly FakeWebhook _webhook = new();
    private readonly ServerFixture _server;

    public RegulatoryApiTests()
    {
        _server = new ServerFixture
        {
            Configure = builder =>
            {
                builder.UseSetting("MrSecScan:ReportingClock:CheckIntervalMinutes", "0");
                builder.UseSetting("MrSecScan:ReportingClock:WarnHoursBefore", "6");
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

    [RequiresPostgresFact]
    public async Task ClockAlertsOncePerStageAndRecordsSubmissions()
    {
        var api = _server.CreateAuthorisedClient();
        var created = await api.PostAsJsonAsync(new Uri("/api/regulatory-cases", UriKind.Relative), new
        {
            kind = CaseKinds.ActivelyExploitedVulnerability,
            title = "RCE in firmware updater",
            productName = "Example Router",
            awareAt = Start.AddHours(-2),
            cveId = "CVE-2027-1234",
        });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var dto = (await created.Content.ReadFromJsonAsync<JsonNode>(Json))!;
        var id = dto["case"]!["id"]!.GetValue<Guid>();
        Assert.Equal(ReportStages.EarlyWarning, dto["next"]!["stage"]!.GetValue<string>());
        Assert.Equal("regulatory_case.opened", Assert.Single(_webhook.Events)["event"]!.GetValue<string>());

        // 18 hours after becoming aware: early warning due soon, alert sent once.
        _clock.Now = Start.AddHours(16);
        Assert.Equal(1, (await CheckAsync(api))["dueSoon"]!.GetValue<int>());
        Assert.Equal(0, (await CheckAsync(api))["dueSoon"]!.GetValue<int>());
        Assert.Equal("regulatory_deadline.due_soon", _webhook.Events[^1]["event"]!.GetValue<string>());

        // Past the deadline: overdue.
        _clock.Now = Start.AddHours(23);
        Assert.Equal(1, (await CheckAsync(api))["overdue"]!.GetValue<int>());
        Assert.Contains("OVERDUE", _webhook.Events[^1]["text"]!.GetValue<string>(), StringComparison.Ordinal);

        var late = await api.PostAsJsonAsync(new Uri($"/api/regulatory-cases/{id}/submissions", UriKind.Relative),
            new SubmissionRequest(ReportStages.EarlyWarning, null, "SRP-2027-0042", null));
        late.EnsureSuccessStatusCode();
        var after = (await late.Content.ReadFromJsonAsync<JsonNode>(Json))!;
        Assert.Equal("SRP-2027-0042", after["case"]!["authorityReference"]!.GetValue<string>());
        Assert.Equal(StageStates.SubmittedLate, after["stages"]![0]!["state"]!.GetValue<string>());
        Assert.StartsWith("Late by 1 hours", after["history"]![1]!["note"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.Equal(ReportStages.Notification, after["next"]!["stage"]!.GetValue<string>());

        var again = await api.PostAsJsonAsync(new Uri($"/api/regulatory-cases/{id}/submissions", UriKind.Relative),
            new SubmissionRequest(ReportStages.EarlyWarning, null, null, null));
        Assert.Equal(HttpStatusCode.BadRequest, again.StatusCode);

        // Fix available: the final report clock starts (14 days).
        var patch = await api.PatchAsJsonAsync(new Uri($"/api/regulatory-cases/{id}", UriKind.Relative),
            new CaseFields { CorrectiveMeasure = "Firmware 4.2.1", CorrectiveMeasureAvailableAt = Start.AddHours(22) });
        patch.EnsureSuccessStatusCode();
        var patched = (await patch.Content.ReadFromJsonAsync<JsonNode>(Json))!;
        Assert.Equal(Start.AddHours(22).AddDays(14), patched["stages"]![2]!["dueAt"]!.GetValue<DateTimeOffset>());

        var draft = await api.GetStringAsync(new Uri($"/api/regulatory-cases/{id}/draft?stage=final_report", UriKind.Relative));
        Assert.Contains("Security update or other corrective measure: Firmware 4.2.1", draft, StringComparison.Ordinal);
        Assert.Contains("CVE: CVE-2027-1234", draft, StringComparison.Ordinal);

        var list = await api.GetFromJsonAsync<JsonArray>(new Uri("/api/regulatory-cases", UriKind.Relative), Json);
        Assert.Single(list!);

        var close = await api.PostAsJsonAsync(new Uri($"/api/regulatory-cases/{id}/close", UriKind.Relative), new CloseCaseRequest("All reports submitted."));
        close.EnsureSuccessStatusCode();
        Assert.Empty((await api.GetFromJsonAsync<JsonArray>(new Uri("/api/regulatory-cases", UriKind.Relative), Json))!);
        Assert.Single((await api.GetFromJsonAsync<JsonArray>(new Uri("/api/regulatory-cases?open=false", UriKind.Relative), Json))!);
    }

    [RequiresPostgresFact]
    public async Task CaseCanStartFromAPortalReport()
    {
        using var scope = _server.Services.CreateScope();
        var submitted = await scope.ServiceProvider.GetRequiredService<ReportService>().SubmitAsync(
            new NewReport("SQL injection in login", "The username field is injectable and attackers are using it now.", "Example Shop", "2.3",
                "critical", true, null, null, null), default);
        var reports = await _server.CreateAuthorisedClient().GetFromJsonAsync<List<ReportSummaryDto>>(new Uri("/api/reports", UriKind.Relative));
        var reportId = Assert.Single(reports!).Id;
        Assert.StartsWith("VR-", submitted.TrackingId, StringComparison.Ordinal);

        var api = _server.CreateAuthorisedClient();
        var created = await api.PostAsJsonAsync(new Uri("/api/regulatory-cases", UriKind.Relative),
            new { kind = CaseKinds.ActivelyExploitedVulnerability, vulnerabilityReportId = reportId });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var c = (await created.Content.ReadFromJsonAsync<JsonNode>(Json))!["case"]!;
        Assert.Equal("SQL injection in login", c["title"]!.GetValue<string>());
        Assert.Equal("Example Shop", c["productName"]!.GetValue<string>());
        Assert.Equal("2.3", c["productVersions"]!.GetValue<string>());
        Assert.Equal(Start, c["awareAt"]!.GetValue<DateTimeOffset>());
    }

    [RequiresPostgresFact]
    public async Task InvalidCasesAreRejected()
    {
        var api = _server.CreateAuthorisedClient();
        async Task<HttpStatusCode> Post(object body) => (await api.PostAsJsonAsync(new Uri("/api/regulatory-cases", UriKind.Relative), body)).StatusCode;

        Assert.Equal(HttpStatusCode.BadRequest, await Post(new { kind = "rumour", title = "x", productName = "p" }));
        Assert.Equal(HttpStatusCode.BadRequest, await Post(new { kind = CaseKinds.ActivelyExploitedVulnerability, regime = Regimes.Nis2, title = "x", productName = "p" }));
        Assert.Equal(HttpStatusCode.BadRequest, await Post(new { kind = CaseKinds.SevereIncident, productName = "p" }));
        Assert.Equal(HttpStatusCode.BadRequest, await Post(new { kind = CaseKinds.SevereIncident, title = "x", productName = "p", awareAt = Start.AddDays(1) }));
        Assert.Equal(HttpStatusCode.BadRequest, await Post(new { kind = CaseKinds.ActivelyExploitedVulnerability, title = "x", productName = "p", cveId = "CVE-12" }));
        Assert.Equal(HttpStatusCode.Created, await Post(new { kind = CaseKinds.SevereIncident, regime = Regimes.Nis2, title = "Ransomware on build servers", productName = "Build farm" }));
        Assert.Equal(HttpStatusCode.Unauthorized, (await _server.CreateClient().GetAsync(new Uri("/api/regulatory-cases", UriKind.Relative))).StatusCode);
    }

    private static async Task<JsonNode> CheckAsync(HttpClient api)
    {
        var response = await api.PostAsync(new Uri("/api/regulatory-cases/check", UriKind.Relative), null);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonNode>(Json))!;
    }
}
