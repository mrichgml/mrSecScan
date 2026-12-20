using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using MrSecScan.Core.Model;
using MrSecScan.Server.Api;
using MrSecScan.Server.Data;
using MrSecScan.Server.Integrations.YouTrack;

namespace MrSecScan.Tests;

/// <summary>An in-memory stand-in for the parts of the YouTrack REST API the sync uses.</summary>
internal sealed class FakeYouTrack : HttpMessageHandler
{
    public const string Token = "perm:test-token";

    public Dictionary<string, (string Summary, string Description, string State)> Issues { get; } = [];

    public List<(string Issue, string Command, string? Comment)> Commands { get; } = [];

    public List<(string Issue, string Text)> Comments { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Headers.Authorization?.ToString() != "Bearer " + Token)
        {
            return new HttpResponseMessage(HttpStatusCode.Unauthorized);
        }

        var path = request.RequestUri!.AbsolutePath;
        var query = Uri.UnescapeDataString(request.RequestUri.Query);
        var body = request.Content is null ? null : JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken));

        if (request.Method == HttpMethod.Get && path == "/api/admin/projects")
        {
            return Json(new JsonArray(new JsonObject { ["id"] = "0-7", ["shortName"] = "SEC" }));
        }

        if (request.Method == HttpMethod.Get && path == "/api/issues")
        {
            var text = query.Split('"')[1];
            var hits = Issues.Where(i => i.Value.Description.Contains(text, StringComparison.Ordinal)).Select(i => (JsonNode)new JsonObject { ["idReadable"] = i.Key });
            return Json(new JsonArray(hits.ToArray()));
        }

        if (request.Method == HttpMethod.Post && path == "/api/issues")
        {
            Assert.Equal("0-7", body!["project"]!["id"]!.GetValue<string>());
            var id = "SEC-" + (Issues.Count + 1);
            Issues[id] = (body["summary"]!.GetValue<string>(), body["description"]!.GetValue<string>(), "Submitted");
            return Json(new JsonObject { ["idReadable"] = id });
        }

        if (request.Method == HttpMethod.Post && path == "/api/commands")
        {
            var issue = body!["issues"]![0]!["idReadable"]!.GetValue<string>();
            var command = body["query"]!.GetValue<string>();
            Commands.Add((issue, command, body["comment"]?.GetValue<string>()));
            if (command.StartsWith("State ", StringComparison.Ordinal))
            {
                Issues[issue] = Issues[issue] with { State = command["State ".Length..] };
            }

            return new HttpResponseMessage(HttpStatusCode.OK);
        }

        if (request.Method == HttpMethod.Post && path.StartsWith("/api/issues/", StringComparison.Ordinal) && path.EndsWith("/comments", StringComparison.Ordinal))
        {
            Comments.Add((path["/api/issues/".Length..^"/comments".Length], body!["text"]!.GetValue<string>()));
            return new HttpResponseMessage(HttpStatusCode.OK);
        }

        if (request.Method == HttpMethod.Get && path.StartsWith("/api/issues/", StringComparison.Ordinal))
        {
            var id = path["/api/issues/".Length..];
            return Issues.TryGetValue(id, out var issue)
                ? Json(new JsonObject
                {
                    ["idReadable"] = id,
                    ["resolved"] = null,
                    ["customFields"] = new JsonArray(
                        new JsonObject { ["name"] = "Priority", ["value"] = new JsonObject { ["name"] = "Major" } },
                        new JsonObject { ["name"] = "State", ["value"] = new JsonObject { ["name"] = issue.State } }),
                })
                : new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        return new HttpResponseMessage(HttpStatusCode.BadRequest);
    }

    private static HttpResponseMessage Json(JsonNode node) =>
        new(HttpStatusCode.OK) { Content = new StringContent(node.ToJsonString(), System.Text.Encoding.UTF8, "application/json") };
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA1001", Justification = "Disposed by xUnit through IAsyncLifetime.")]
public sealed class YouTrackSyncTests : IAsyncLifetime
{
    private readonly FakeYouTrack _youTrack = new();
    private readonly ServerFixture _server;

    public YouTrackSyncTests()
    {
        _server = new ServerFixture
        {
            Configure = builder =>
            {
                builder.UseSetting("MrSecScan:YouTrack:BaseUrl", "https://youtrack.example.invalid/");
                builder.UseSetting("MrSecScan:YouTrack:Token", FakeYouTrack.Token);
                builder.UseSetting("MrSecScan:YouTrack:SyncIntervalMinutes", "0");
                builder.UseSetting("MrSecScan:YouTrack:CreateCommand", "Type Security");
                builder.UseSetting("MrSecScan:YouTrack:SeverityCommands:critical", "Priority Show-stopper");
                builder.ConfigureTestServices(services =>
                    services.AddHttpClient<YouTrackClient>().ConfigurePrimaryHttpMessageHandler(() => _youTrack));
            },
        };
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        await _server.DisposeAsync();
        _youTrack.Dispose();
    }

    private static readonly (string, string, string, int, Severity) Critical = ("cppcheck", "bufferOverflow", "src/a.cpp", 3, Severity.Critical);
    private static readonly (string, string, string, int, Severity) High = ("cppcheck", "nullPointer", "src/b.cpp", 5, Severity.High);
    private static readonly (string, string, string, int, Severity) Medium = ("cppcheck", "memleak", "src/c.cpp", 7, Severity.Medium);

    private static async Task<YouTrackSyncResult> SyncAsync(HttpClient client, Guid projectId)
    {
        var response = await client.PostAsync(new Uri($"/api/projects/{projectId}/youtrack/sync", UriKind.Relative), null);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<YouTrackSyncResult>())!;
    }

    private static async Task EnableAsync(HttpClient client, Guid projectId, string minSeverity = "high")
    {
        var response = await client.PutAsJsonAsync($"/api/projects/{projectId}/youtrack", new YouTrackSettingsRequest("SEC", minSeverity));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [RequiresPostgresFact]
    public async Task Creates_issues_once_for_findings_at_or_above_the_threshold()
    {
        using var client = _server.CreateAuthorisedClient();
        var scan = await ServerApiTests.UploadAsync(client, ServerApiTests.Sarif(Critical, High, Medium));
        await EnableAsync(client, scan.ProjectId);

        var first = await SyncAsync(client, scan.ProjectId);
        Assert.Equal(2, first.Created);
        Assert.Empty(first.Errors);
        Assert.Equal(2, _youTrack.Issues.Count);
        Assert.StartsWith("[mrSecScan] critical: bufferOverflow", _youTrack.Issues["SEC-1"].Summary, StringComparison.Ordinal);
        Assert.Contains(("SEC-1", "Type Security Priority Show-stopper", (string?)null), _youTrack.Commands);
        Assert.Contains(("SEC-2", "Type Security", (string?)null), _youTrack.Commands);

        var findings = await ServerApiTests.FindingsAsync(client, scan.ProjectId);
        var critical = findings.Single(f => f.RuleId == "bufferOverflow");
        Assert.Equal("SEC-1", critical.YouTrackIssueId);
        Assert.Contains("mrSecScan fingerprint: " + critical.Fingerprint, _youTrack.Issues["SEC-1"].Description, StringComparison.Ordinal);
        Assert.Null(findings.Single(f => f.RuleId == "memleak").YouTrackIssueId);

        var second = await SyncAsync(client, scan.ProjectId);
        Assert.Equal((0, 0), (second.Created, second.Linked));
        Assert.Equal(2, _youTrack.Issues.Count);
    }

    [RequiresPostgresFact]
    public async Task Links_an_existing_issue_instead_of_creating_a_duplicate()
    {
        using var client = _server.CreateAuthorisedClient();
        var scan = await ServerApiTests.UploadAsync(client, ServerApiTests.Sarif(High));
        var finding = (await ServerApiTests.FindingsAsync(client, scan.ProjectId)).Single();
        _youTrack.Issues["SEC-1"] = ("old", "created before a crash\nmrSecScan fingerprint: " + finding.Fingerprint, "Open");
        await EnableAsync(client, scan.ProjectId);

        var result = await SyncAsync(client, scan.ProjectId);

        Assert.Equal((0, 1), (result.Created, result.Linked));
        Assert.Single(_youTrack.Issues);
        Assert.Equal("SEC-1", (await ServerApiTests.FindingsAsync(client, scan.ProjectId)).Single().YouTrackIssueId);
    }

    [RequiresPostgresFact]
    public async Task YouTrack_decisions_become_audited_triage()
    {
        using var client = _server.CreateAuthorisedClient();
        var scan = await ServerApiTests.UploadAsync(client, ServerApiTests.Sarif(High));
        await EnableAsync(client, scan.ProjectId);
        await SyncAsync(client, scan.ProjectId);

        _youTrack.Issues["SEC-1"] = _youTrack.Issues["SEC-1"] with { State = "Won't fix" };
        var result = await SyncAsync(client, scan.ProjectId);

        Assert.Equal(1, result.PulledFromYouTrack);
        var finding = (await ServerApiTests.FindingsAsync(client, scan.ProjectId)).Single();
        Assert.Equal("wont_fix", finding.State);
        Assert.Equal("Won't fix", finding.YouTrackState);
        var history = (await client.GetFromJsonAsync<List<TriageEventDto>>($"/api/findings/{finding.Id}/history"))!;
        Assert.Equal("youtrack", history[^1].Actor);
        Assert.Contains("SEC-1", history[^1].Reason, StringComparison.Ordinal);

        // An unchanged state is not applied again, so a later manual triage in mrSecScan is not overwritten.
        await client.PostAsJsonAsync($"/api/findings/{finding.Id}/triage", new TriageRequest("confirmed", null, null));
        Assert.Equal(0, (await SyncAsync(client, scan.ProjectId)).PulledFromYouTrack);
        Assert.Equal("confirmed", (await ServerApiTests.FindingsAsync(client, scan.ProjectId)).Single().State);
    }

    [RequiresPostgresFact]
    public async Task Scan_results_move_issues_to_fixed_and_reopened()
    {
        using var client = _server.CreateAuthorisedClient();
        var scan = await ServerApiTests.UploadAsync(client, ServerApiTests.Sarif(Critical, High));
        await EnableAsync(client, scan.ProjectId);
        await SyncAsync(client, scan.ProjectId);
        var highIssue = (await ServerApiTests.FindingsAsync(client, scan.ProjectId)).Single(f => f.RuleId == "nullPointer").YouTrackIssueId!;

        await ServerApiTests.UploadAsync(client, ServerApiTests.Sarif(Critical));
        Assert.Equal(1, (await SyncAsync(client, scan.ProjectId)).PushedToYouTrack);
        var fixedCommand = _youTrack.Commands.Last();
        Assert.Equal((highIssue, "State Fixed"), (fixedCommand.Issue, fixedCommand.Command));
        Assert.Contains("no longer reported", fixedCommand.Comment, StringComparison.Ordinal);
        Assert.Equal(0, (await SyncAsync(client, scan.ProjectId)).PushedToYouTrack);

        await ServerApiTests.UploadAsync(client, ServerApiTests.Sarif(Critical, High));
        Assert.Equal(1, (await SyncAsync(client, scan.ProjectId)).PushedToYouTrack);
        Assert.Equal((highIssue, "State Reopened"), (_youTrack.Commands.Last().Issue, _youTrack.Commands.Last().Command));
        Assert.Equal("Reopened", _youTrack.Issues[highIssue].State);
    }

    [RequiresPostgresFact]
    public async Task Settings_are_validated()
    {
        using var client = _server.CreateAuthorisedClient();
        var scan = await ServerApiTests.UploadAsync(client, ServerApiTests.Sarif(High));
        var bad = await client.PutAsJsonAsync($"/api/projects/{scan.ProjectId}/youtrack", new YouTrackSettingsRequest("SEC", "urgent"));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        bad = await client.PutAsJsonAsync($"/api/projects/{scan.ProjectId}/youtrack", new YouTrackSettingsRequest("SEC project!", "high"));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

        var off = await SyncAsync(client, scan.ProjectId);
        Assert.Contains("not enabled", off.Errors.Single(), StringComparison.Ordinal);
    }
}

public class YouTrackFormattingTests
{
    [Theory]
    [InlineData("high", new[] { "critical", "high" })]
    [InlineData("critical", new[] { "critical" })]
    [InlineData("info", new[] { "critical", "high", "medium", "low", "info" })]
    [InlineData("bogus", new string[0])]
    public void Severity_threshold(string min, string[] expected) => Assert.Equal(expected, Severities.AtOrAbove(min));

    [Fact]
    public void Description_has_details_link_and_fingerprint()
    {
        var finding = new MrSecScan.Server.Data.Finding
        {
            Fingerprint = new string('a', 64), Kind = "dependency_vuln", Engine = "osv-scanner", RuleId = "GHSA-jfh8-c2jp-5v3q",
            Title = "Log4Shell", Severity = "critical", Path = "pom.xml", Line = 1, Cwes = ["CWE-502"], Purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        };
        var project = new Project { Name = "svc" };
        var text = YouTrackSyncService.Description(finding, project, new YouTrackOptions { ServerPublicUrl = "https://scan.example.org/" });

        Assert.Contains("| Severity | critical |", text, StringComparison.Ordinal);
        Assert.Contains("[CWE-502](https://cwe.mitre.org/data/definitions/502.html)", text, StringComparison.Ordinal);
        Assert.Contains("`pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`", text, StringComparison.Ordinal);
        Assert.Contains($"https://scan.example.org/api/findings/{finding.Id}", text, StringComparison.Ordinal);
        Assert.EndsWith("mrSecScan fingerprint: " + new string('a', 64) + Environment.NewLine, text, StringComparison.Ordinal);
        Assert.Equal("[mrSecScan] critical: Log4Shell", YouTrackSyncService.Summary(finding));
    }
}
