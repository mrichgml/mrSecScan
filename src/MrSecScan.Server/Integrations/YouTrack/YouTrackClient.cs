using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace MrSecScan.Server.Integrations.YouTrack;

public sealed record YouTrackIssue(string IdReadable, string? State, bool Resolved);

/// <summary>Thin client for the YouTrack REST API (https://www.jetbrains.com/help/youtrack/devportal/youtrack-rest-api.html).</summary>
public sealed class YouTrackClient(HttpClient http, IOptionsMonitor<YouTrackOptions> options)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>Resolves a project short name ("SEC") to its entity id ("0-12").</summary>
    public async Task<string?> GetProjectIdAsync(string shortName, CancellationToken ct)
    {
        var projects = await SendAsync<List<ProjectDto>>(HttpMethod.Get,
            $"api/admin/projects?fields=id,shortName&query={Uri.EscapeDataString(shortName)}&$top=100", null, ct).ConfigureAwait(false);
        return projects?.FirstOrDefault(p => string.Equals(p.ShortName, shortName, StringComparison.OrdinalIgnoreCase))?.Id;
    }

    /// <summary>Finds an issue whose description contains the fingerprint (guards against duplicates after a crash).</summary>
    public async Task<string?> FindIssueByTextAsync(string shortName, string text, CancellationToken ct)
    {
        var query = Uri.EscapeDataString($"project: {{{shortName}}} \"{text}\"");
        var issues = await SendAsync<List<IssueDto>>(HttpMethod.Get, $"api/issues?query={query}&fields=idReadable&$top=1", null, ct).ConfigureAwait(false);
        return issues?.FirstOrDefault()?.IdReadable;
    }

    public async Task<string> CreateIssueAsync(string projectId, string summary, string description, CancellationToken ct)
    {
        var body = new { project = new { id = projectId }, summary, description };
        var created = await SendAsync<IssueDto>(HttpMethod.Post, "api/issues?fields=idReadable", body, ct).ConfigureAwait(false);
        return created?.IdReadable ?? throw new InvalidOperationException("YouTrack did not return the new issue id.");
    }

    public Task ApplyCommandAsync(string issueId, string command, string? comment, CancellationToken ct) =>
        SendAsync<JsonElement?>(HttpMethod.Post, "api/commands",
            new { query = command, issues = new[] { new { idReadable = issueId } }, comment }, ct);

    public Task AddCommentAsync(string issueId, string text, CancellationToken ct) =>
        SendAsync<JsonElement?>(HttpMethod.Post, $"api/issues/{Uri.EscapeDataString(issueId)}/comments", new { text }, ct);

    public async Task<YouTrackIssue?> GetIssueAsync(string issueId, CancellationToken ct)
    {
        var issue = await SendAsync<IssueDto>(HttpMethod.Get,
            $"api/issues/{Uri.EscapeDataString(issueId)}?fields=idReadable,resolved,customFields(name,value(name))", null, ct).ConfigureAwait(false);
        if (issue is null)
        {
            return null;
        }

        var stateField = options.CurrentValue.StateField;
        var state = issue.CustomFields?.FirstOrDefault(f => string.Equals(f.Name, stateField, StringComparison.OrdinalIgnoreCase))?.Value;
        var stateName = state is { ValueKind: JsonValueKind.Object } v && v.TryGetProperty("name", out var n) ? n.GetString() : null;
        return new YouTrackIssue(issue.IdReadable ?? issueId, stateName, issue.Resolved is not null);
    }

    private async Task<T?> SendAsync<T>(HttpMethod method, string relative, object? body, CancellationToken ct)
    {
        var settings = options.CurrentValue;
        if (!settings.IsConfigured)
        {
            throw new InvalidOperationException("YouTrack is not configured (MrSecScan:YouTrack:BaseUrl and Token).");
        }

        var baseUri = new Uri(settings.BaseUrl!.EndsWith('/') ? settings.BaseUrl : settings.BaseUrl + "/");
        if (baseUri.Scheme != Uri.UriSchemeHttps && !settings.AllowHttp)
        {
            throw new InvalidOperationException("YouTrack BaseUrl must use https (set AllowHttp only for local testing).");
        }

        using var request = new HttpRequestMessage(method, new Uri(baseUri, relative));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", settings.Token);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (body is not null)
        {
            request.Content = JsonContent.Create(body, options: Json);
        }

        using var response = await http.SendAsync(request, ct).ConfigureAwait(false);
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound && method == HttpMethod.Get)
        {
            return default;
        }

        if (!response.IsSuccessStatusCode)
        {
            var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new HttpRequestException($"YouTrack {method} {relative.Split('?')[0]} failed: {(int)response.StatusCode} {text[..Math.Min(text.Length, 300)]}");
        }

        if (response.Content.Headers.ContentLength == 0)
        {
            return default;
        }

        var raw = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        return raw.Length == 0 ? default : JsonSerializer.Deserialize<T>(raw, Json);
    }

    private sealed record ProjectDto(string? Id, string? ShortName);

    private sealed record IssueDto(string? IdReadable, long? Resolved, List<CustomFieldDto>? CustomFields);

    private sealed record CustomFieldDto(string? Name, [property: JsonPropertyName("value")] JsonElement Value);
}
