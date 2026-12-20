using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace MrSecScan.VisualStudio.Core;

public sealed class ServerException(string message, HttpStatusCode? status = null) : Exception(message)
{
    public HttpStatusCode? Status { get; } = status;
}

public sealed record ServerProject(string Id, string Name, string DefaultBranch, string? YouTrackProject);

/// <summary>
/// Talks to the mrSecScan server API (docs/server.md) with an <c>X-Api-Key</c>. The key is only sent over https,
/// except to localhost or when <c>allowHttp</c> is set, matching the CLI's <c>upload</c> rule.
/// </summary>
public sealed class ServerClient : IDisposable
{
    private const int MaxPageSize = 500;
    private readonly HttpClient http;
    private readonly Uri baseUri;
    private readonly string apiKey;

    public ServerClient(string baseUrl, string apiKey, bool allowHttp = false, HttpMessageHandler? handler = null)
    {
        if (!Uri.TryCreate((baseUrl ?? "").Trim().TrimEnd('/') + "/", UriKind.Absolute, out var parsed))
        {
            throw new ArgumentException("The server URL is not a valid absolute URL.", nameof(baseUrl));
        }

        if (!(parsed.Scheme == Uri.UriSchemeHttps || (parsed.Scheme == Uri.UriSchemeHttp && (allowHttp || IsLocal(parsed.Host)))))
        {
            throw new ArgumentException(
                "The server URL must be https://, so the API key is never sent in clear text. Plain http is allowed for localhost, or when \"allowHttp\" is set.",
                nameof(baseUrl));
        }

        if (string.IsNullOrWhiteSpace(apiKey))
        {
            throw new ArgumentException("An API key is needed. Use Extensions | mrSecScan | Set API key, or set MRSECSCAN_API_KEY.", nameof(apiKey));
        }

        this.baseUri = parsed;
        this.apiKey = apiKey;
        this.http = handler is null
            ? new HttpClient { Timeout = TimeSpan.FromSeconds(60) }
            : new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(60) };
    }

    public async Task<IReadOnlyList<ServerProject>> ProjectsAsync(CancellationToken cancellationToken = default)
    {
        using var document = await this.GetJsonAsync("api/projects", cancellationToken).ConfigureAwait(false);
        return ArrayOf(document, "api/projects")
            .Select(p => new ServerProject(p.Str("id") ?? "", p.Str("name") ?? "", p.Str("defaultBranch") ?? "main", p.Str("youTrackProject")))
            .ToList();
    }

    /// <summary>Fetches findings page by page (the server returns at most 500 a call), most severe first.</summary>
    public async Task<IReadOnlyList<Finding>> FindingsAsync(
        string projectId,
        string? state = "open",
        int pageSize = MaxPageSize,
        int limit = 5000,
        bool includeDuplicates = false,
        CancellationToken cancellationToken = default)
    {
        pageSize = Math.Clamp(pageSize, 1, MaxPageSize);
        var all = new List<Finding>();
        while (all.Count < limit)
        {
            var query = string.Create(CultureInfo.InvariantCulture, $"skip={all.Count}&take={pageSize}");
            if (state is not null)
            {
                query += "&state=" + Uri.EscapeDataString(state);
            }

            if (includeDuplicates)
            {
                query += "&includeDuplicates=true";
            }

            var path = $"api/projects/{Uri.EscapeDataString(projectId)}/findings?{query}";
            using var document = await this.GetJsonAsync(path, cancellationToken).ConfigureAwait(false);
            var page = ArrayOf(document, path).Select(ToFinding).ToList();
            all.AddRange(page);
            if (page.Count < pageSize)
            {
                break;
            }
        }

        return all;
    }

    public async Task<Finding> TriageAsync(string findingId, TriageRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var body = new Dictionary<string, string?>
        {
            ["state"] = request.State,
            ["reason"] = request.Reason,
            ["expires"] = request.Expires?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
        };
        if (!string.IsNullOrWhiteSpace(request.Justification))
        {
            body["justification"] = request.Justification.Trim();
        }
        using var message = new HttpRequestMessage(HttpMethod.Post, new Uri(this.baseUri, $"api/findings/{Uri.EscapeDataString(findingId)}/triage"))
        {
            Content = JsonContent.Create(body),
        };
        using var document = await this.SendAsync(message, cancellationToken).ConfigureAwait(false);
        return ToFinding(document.RootElement);
    }

    public async Task<IReadOnlyList<TriageEvent>> HistoryAsync(string findingId, CancellationToken cancellationToken = default)
    {
        var path = $"api/findings/{Uri.EscapeDataString(findingId)}/history";
        using var document = await this.GetJsonAsync(path, cancellationToken).ConfigureAwait(false);
        return ArrayOf(document, path)
            .Select(e => new TriageEvent(e.Str("fromState"), e.Str("toState") ?? "", e.Str("actor") ?? "", e.Str("reason"), e.Str("at") ?? ""))
            .ToList();
    }

    public void Dispose() => this.http.Dispose();

    internal static bool IsLocal(string host) => host is "localhost" or "127.0.0.1" or "::1" or "[::1]";

    internal static string ErrorMessage(HttpStatusCode status, string body)
    {
        string? detail = null;
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            if (root.Obj("errors") is { } errors)
            {
                detail = string.Join(" ", errors.EnumerateObject().SelectMany(p => p.Value.ValueKind == JsonValueKind.Array ? p.Value.EnumerateArray() : []).Select(v => v.ToString()));
            }

            detail ??= root.Str("error") ?? root.Str("detail") ?? root.Str("title");
        }
        catch (JsonException)
        {
            // Not JSON; the status code says enough.
        }

        var code = (int)status;
        return status switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => $"The server refused the API key (HTTP {code}).",
            HttpStatusCode.NotFound => "Not found on the server (HTTP 404). Check the project id.",
            _ => $"Server error (HTTP {code})" + (string.IsNullOrWhiteSpace(detail) ? "." : ": " + detail),
        };
    }

    internal static Finding ToFinding(JsonElement json) => new()
    {
        Id = json.Str("id"),
        Fingerprint = json.Str("fingerprint") ?? "",
        Engine = json.Str("engine") ?? "",
        RuleId = json.Str("ruleId") ?? "",
        Title = json.Str("title") ?? "",
        Severity = SeverityNames.FromWire(json.Str("severity")),
        State = json.Str("state") ?? TriageStates.New,
        Kind = json.Str("kind") ?? "sast",
        Path = json.Str("path") ?? "",
        Line = Math.Max(1, json.Int("line") ?? 1),
        Cwes = json.Strings("cwes"),
        Purl = json.Str("purl"),
        StateReason = json.Str("stateReason"),
        AcceptedRiskExpires = json.Str("acceptedRiskExpires"),
        YouTrackIssueId = json.Str("youTrackIssueId"),
        DuplicateOfId = json.Str("duplicateOfId"),
        VexJustification = json.Str("vexJustification"),
        IntroducedCommit = json.Str("introducedCommit"),
        FixedCommit = json.Str("fixedCommit"),
    };

    private static JsonElement.ArrayEnumerator ArrayOf(JsonDocument document, string path) =>
        document.RootElement.ValueKind == JsonValueKind.Array
            ? document.RootElement.EnumerateArray()
            : throw new ServerException($"Unexpected response from {path.Split('?')[0]}.");

    private async Task<JsonDocument> GetJsonAsync(string path, CancellationToken cancellationToken)
    {
        using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(this.baseUri, path));
        return await this.SendAsync(message, cancellationToken).ConfigureAwait(false);
    }

    private async Task<JsonDocument> SendAsync(HttpRequestMessage message, CancellationToken cancellationToken)
    {
        message.Headers.Add("X-Api-Key", this.apiKey);
        message.Headers.Accept.ParseAdd("application/json");
        using var response = await this.http.SendAsync(message, cancellationToken).ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new ServerException(ErrorMessage(response.StatusCode, body), response.StatusCode);
        }

        try
        {
            return JsonDocument.Parse(body);
        }
        catch (JsonException e)
        {
            throw new ServerException("The server sent a response that is not JSON: " + e.Message);
        }
    }
}
