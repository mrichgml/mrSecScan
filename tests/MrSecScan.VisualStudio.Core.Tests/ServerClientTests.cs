using System.Net;
using System.Text;
using MrSecScan.VisualStudio.Core;

namespace MrSecScan.VisualStudio.Core.Tests;

public sealed class ServerClientTests
{
    private sealed class FakeHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<(HttpRequestMessage Request, string? Body)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            this.Requests.Add((request, body));
            return respond(request, body);
        }
    }

    private static HttpResponseMessage Json(string json, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private static string FindingJson(int i) =>
        $$"""{ "id": "id-{{i}}", "fingerprint": "fp-{{i}}", "engine": "roslyn", "ruleId": "CA3001", "title": "t", "severity": "high", "state": "confirmed", "kind": "sast", "path": "a.cs", "line": {{i}}, "cwes": ["CWE-89"], "youTrackIssueId": "SEC-1", "vexJustification": "code_not_reachable", "introducedCommit": "1001", "fixedCommit": "1003" }""";

    [Theory]
    [InlineData("http://example.com", false)]
    [InlineData("ftp://example.com", false)]
    [InlineData("not a url", false)]
    [InlineData("https://example.com", true)]
    [InlineData("http://localhost:5080", true)]
    [InlineData("http://127.0.0.1:5080", true)]
    public void RequiresHttpsExceptLocally(string url, bool allowed)
    {
        if (allowed)
        {
            using var client = new ServerClient(url, "key");
        }
        else
        {
            Assert.Throws<ArgumentException>(() => new ServerClient(url, "key"));
        }
    }

    [Fact]
    public void AllowsPlainHttpWhenAsked()
    {
        using var client = new ServerClient("http://mrsecscan:8080", "key", allowHttp: true);
    }

    [Fact]
    public void RequiresAnApiKey() => Assert.Throws<ArgumentException>(() => new ServerClient("https://example.com", " "));

    [Fact]
    public async Task PagesThroughFindingsAndSendsTheKey()
    {
        using var handler = new FakeHandler((request, _) =>
        {
            var skip = request.RequestUri!.Query.Contains("skip=0", StringComparison.Ordinal) ? 0 : 2;
            var items = skip == 0 ? new[] { FindingJson(1), FindingJson(2) } : [FindingJson(3)];
            return Json("[" + string.Join(",", items) + "]");
        });
        using var client = new ServerClient("https://server.example/", "secret", handler: handler);

        var findings = await client.FindingsAsync("p 1", pageSize: 2, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(3, findings.Count);
        Assert.Equal(2, handler.Requests.Count);
        Assert.All(handler.Requests, r => Assert.Equal("secret", r.Request.Headers.GetValues("X-Api-Key").Single()));
        Assert.Equal("/api/projects/p%201/findings", handler.Requests[0].Request.RequestUri!.AbsolutePath);
        Assert.Contains("state=open", handler.Requests[0].Request.RequestUri!.Query, StringComparison.Ordinal);
        var first = findings[0];
        Assert.Equal("id-1", first.Id);
        Assert.Equal(Severity.High, first.Severity);
        Assert.Equal(TriageStates.Confirmed, first.State);
        Assert.Equal("SEC-1", first.YouTrackIssueId);
        Assert.Equal(["CWE-89"], first.Cwes);
        Assert.Equal("code_not_reachable", first.VexJustification);
        Assert.Equal("1001", first.IntroducedCommit);
        Assert.Equal("1003", first.FixedCommit);
    }

    [Fact]
    public async Task PostsTriage()
    {
        using var handler = new FakeHandler((_, _) => Json(FindingJson(7).Replace("confirmed", "accepted_risk", StringComparison.Ordinal)));
        using var client = new ServerClient("https://server.example", "k", handler: handler);

        var result = await client.TriageAsync("id-7", new TriageRequest(TriageStates.AcceptedRisk, "Mitigated by WAF", new DateOnly(2027, 3, 1)), TestContext.Current.CancellationToken);

        var (request, body) = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("/api/findings/id-7/triage", request.RequestUri!.AbsolutePath);
        Assert.Contains("\"state\":\"accepted_risk\"", body, StringComparison.Ordinal);
        Assert.Contains("\"expires\":\"2027-03-01\"", body, StringComparison.Ordinal);
        Assert.Contains("\"reason\":\"Mitigated by WAF\"", body, StringComparison.Ordinal);
        Assert.DoesNotContain("justification", body, StringComparison.Ordinal);
        Assert.Equal(TriageStates.AcceptedRisk, result.State);
    }

    [Fact]
    public async Task PostsTriageWithAVexJustification()
    {
        using var handler = new FakeHandler((_, _) => Json(FindingJson(7).Replace("confirmed", "false_positive", StringComparison.Ordinal).Replace("sast", "dependency_vuln", StringComparison.Ordinal)));
        using var client = new ServerClient("https://server.example", "k", handler: handler);

        var result = await client.TriageAsync(
            "id-7",
            new TriageRequest(TriageStates.FalsePositive, "Not reachable", null, "code_not_reachable"),
            TestContext.Current.CancellationToken);

        var (_, body) = Assert.Single(handler.Requests);
        Assert.Contains("\"justification\":\"code_not_reachable\"", body, StringComparison.Ordinal);
        Assert.Equal("code_not_reachable", result.VexJustification);
        Assert.Equal(FindingKinds.DependencyVuln, result.Kind);
    }

    [Fact]
    public async Task ReadsHistoryAndProjects()
    {
        using var handler = new FakeHandler((request, _) => request.RequestUri!.AbsolutePath.EndsWith("/history", StringComparison.Ordinal)
            ? Json("""[{ "fromState": "new", "toState": "confirmed", "actor": "alice", "reason": null, "at": "2026-12-20T10:00:00Z" }]""")
            : Json("""[{ "id": "p1", "name": "web", "defaultBranch": "main", "youTrackProject": "SEC" }]"""));
        using var client = new ServerClient("https://server.example", "k", handler: handler);

        var history = Assert.Single(await client.HistoryAsync("f1", TestContext.Current.CancellationToken));
        var project = Assert.Single(await client.ProjectsAsync(TestContext.Current.CancellationToken));

        Assert.Equal("confirmed", history.ToState);
        Assert.Equal("alice", history.Actor);
        Assert.Equal(new ServerProject("p1", "web", "main", "SEC"), project);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, "", "The server refused the API key (HTTP 401).")]
    [InlineData(HttpStatusCode.NotFound, "", "Not found on the server (HTTP 404). Check the project id.")]
    [InlineData(HttpStatusCode.BadRequest, """{"errors":{"reason":["A reason is required."]}}""", "Server error (HTTP 400): A reason is required.")]
    [InlineData(HttpStatusCode.Conflict, """{"error":"Fixed findings cannot be triaged."}""", "Server error (HTTP 409): Fixed findings cannot be triaged.")]
    [InlineData(HttpStatusCode.InternalServerError, "<html>", "Server error (HTTP 500).")]
    public async Task TurnsErrorsIntoMessages(HttpStatusCode status, string body, string expected)
    {
        using var handler = new FakeHandler((_, _) => Json(body, status));
        using var client = new ServerClient("https://server.example", "k", handler: handler);

        var error = await Assert.ThrowsAsync<ServerException>(() => client.ProjectsAsync(TestContext.Current.CancellationToken));

        Assert.Equal(expected, error.Message);
        Assert.Equal(status, error.Status);
    }

    [Fact]
    public async Task RejectsNonArrayResponses()
    {
        using var handler = new FakeHandler((_, _) => Json("{}"));
        using var client = new ServerClient("https://server.example", "k", handler: handler);

        await Assert.ThrowsAsync<ServerException>(() => client.ProjectsAsync(TestContext.Current.CancellationToken));
    }
}
