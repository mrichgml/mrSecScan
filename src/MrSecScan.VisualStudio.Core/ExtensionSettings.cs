using System.Text.Json;

namespace MrSecScan.VisualStudio.Core;

/// <summary>
/// Per-repository settings, read from <c>.mrsecscan/visualstudio.json</c> at the repository root
/// (see <see cref="WorkspaceRoot"/>), so the team can share them in source control. The API key is never stored here.
/// </summary>
public sealed record ExtensionSettings
{
    public const string RelativePath = ".mrsecscan/visualstudio.json";

    /// <summary>For example <c>https://mrsecscan.example.com</c>. Empty means local scans only.</summary>
    public string? ServerUrl { get; init; }

    /// <summary>The server project's id, from <c>GET /api/projects</c>.</summary>
    public string? ProjectId { get; init; }

    /// <summary>Only for private networks such as Docker Compose; localhost is always allowed.</summary>
    public bool AllowHttp { get; init; }

    /// <summary>Path to the CLI, or <c>mrsecscan</c> if it is on PATH.</summary>
    public string Cli { get; init; } = "mrsecscan";

    /// <summary>Optional engine list, for example <c>roslyn,opengrep</c>.</summary>
    public IReadOnlyList<string> Engines { get; init; } = [];

    /// <summary>The folder that holds <c>.mrsecscan</c>; finding paths are relative to it.</summary>
    public string? RepositoryRoot { get; init; }

    public bool HasServer => !string.IsNullOrWhiteSpace(this.ServerUrl) && !string.IsNullOrWhiteSpace(this.ProjectId);

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    /// <summary>
    /// Finds the repository root (see <see cref="WorkspaceRoot"/>) and reads
    /// <c>.mrsecscan/visualstudio.json</c> from that folder when the file exists.
    /// Without a file, the repository root is used with defaults.
    /// </summary>
    public static ExtensionSettings Load(string startDirectory, string? p4ConfigFileName = null)
    {
        var root = WorkspaceRoot.Find(startDirectory, p4ConfigFileName);
        var file = Path.Combine(root, RelativePath);
        if (File.Exists(file))
        {
            return Parse(File.ReadAllText(file)) with { RepositoryRoot = root };
        }

        return new ExtensionSettings { RepositoryRoot = root };
    }

    public static ExtensionSettings Parse(string json)
    {
        try
        {
            var settings = JsonSerializer.Deserialize<ExtensionSettings>(json, Options) ?? new ExtensionSettings();
            return settings with
            {
                Cli = string.IsNullOrWhiteSpace(settings.Cli) ? "mrsecscan" : settings.Cli.Trim(),
                Engines = (settings.Engines ?? []).Select(e => e.Trim()).Where(e => e.Length > 0).ToList(),
                RepositoryRoot = null,
            };
        }
        catch (JsonException e)
        {
            throw new InvalidDataException($"{RelativePath} is not valid JSON: {e.Message}", e);
        }
    }
}
