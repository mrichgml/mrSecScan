using Microsoft.VisualStudio.Extensibility;
using Microsoft.VisualStudio.Extensibility.Commands;
using Microsoft.VisualStudio.Extensibility.Shell;
using MrSecScan.VisualStudio.Core;

namespace MrSecScan.VisualStudio;

/// <summary>The Extensions | mrSecScan menu.</summary>
internal static class MenuDefinition
{
    [VisualStudioContribution]
    public static MenuConfiguration MrSecScanMenu => new("%MrSecScan.Menu.DisplayName%")
    {
        Placements = [CommandPlacement.KnownPlacements.ExtensionsMenu],
        Children =
        [
            MenuChild.Command<ShowFindingsCommand>(),
            MenuChild.Separator,
            MenuChild.Command<RefreshFromServerCommand>(),
            MenuChild.Command<ScanSolutionCommand>(),
            MenuChild.Separator,
            MenuChild.Command<EditSettingsCommand>(),
            MenuChild.Command<SetApiKeyCommand>(),
        ],
    };
}

[VisualStudioContribution]
internal sealed class ShowFindingsCommand(VisualStudioExtensibility extensibility) : Command(extensibility)
{
    public override CommandConfiguration CommandConfiguration => new("%MrSecScan.ShowFindings.DisplayName%")
    {
        Icon = new(ImageMoniker.KnownValues.StatusSecurityWarning, IconSettings.IconAndText),
    };

    public override Task ExecuteCommandAsync(IClientContext context, CancellationToken cancellationToken) =>
        this.Extensibility.Shell().ShowToolWindowAsync<FindingsToolWindow>(activate: true, cancellationToken);
}

[VisualStudioContribution]
internal sealed class RefreshFromServerCommand(VisualStudioExtensibility extensibility, FindingsService service) : Command(extensibility)
{
    public override CommandConfiguration CommandConfiguration => new("%MrSecScan.Refresh.DisplayName%")
    {
        Icon = new(ImageMoniker.KnownValues.Refresh, IconSettings.IconAndText),
    };

    public override Task ExecuteCommandAsync(IClientContext context, CancellationToken cancellationToken) =>
        CommandHelpers.RunAsync(this.Extensibility, service.RefreshFromServerAsync, cancellationToken);
}

[VisualStudioContribution]
internal sealed class ScanSolutionCommand(VisualStudioExtensibility extensibility, FindingsService service) : Command(extensibility)
{
    public override CommandConfiguration CommandConfiguration => new("%MrSecScan.Scan.DisplayName%")
    {
        Icon = new(ImageMoniker.KnownValues.Run, IconSettings.IconAndText),
    };

    public override Task ExecuteCommandAsync(IClientContext context, CancellationToken cancellationToken) =>
        CommandHelpers.RunAsync(this.Extensibility, service.ScanSolutionAsync, cancellationToken);
}

/// <summary>Opens <c>.mrsecscan/visualstudio.json</c>, creating it with commented defaults the first time.</summary>
[VisualStudioContribution]
internal sealed class EditSettingsCommand(VisualStudioExtensibility extensibility, FindingsService service) : Command(extensibility)
{
    internal const string Template = """
        {
          // mrSecScan settings for Visual Studio. Share this file with the team; never put the API key here.
          // Server URL, for example "https://mrsecscan.example.com". Leave empty for local scans only.
          "serverUrl": "",
          // The server project's id, from GET /api/projects.
          "projectId": "",
          // Only for private networks such as Docker Compose; localhost is always allowed.
          "allowHttp": false,
          // Path to the mrsecscan CLI, or "mrsecscan" if it is on PATH.
          "cli": "mrsecscan",
          // Optional engine list for local scans, for example ["roslyn", "opengrep"].
          "engines": []
        }
        """;

    public override CommandConfiguration CommandConfiguration => new("%MrSecScan.EditSettings.DisplayName%")
    {
        Icon = new(ImageMoniker.KnownValues.Settings, IconSettings.IconAndText),
    };

    public override async Task ExecuteCommandAsync(IClientContext context, CancellationToken cancellationToken)
    {
        await CommandHelpers.RunAsync(this.Extensibility, async ct =>
        {
            var settings = await service.LoadSettingsAsync(ct);
            var file = Path.Combine(settings.RepositoryRoot!, ExtensionSettings.RelativePath);
            if (!File.Exists(file))
            {
                Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                await File.WriteAllTextAsync(file, Template + Environment.NewLine, ct);
            }

            await this.Extensibility.Documents().OpenDocumentAsync(new Uri(file), ct);
        }, cancellationToken);
    }
}

/// <summary>Saves the API key for the configured server in the Windows Credential Manager.</summary>
[VisualStudioContribution]
internal sealed class SetApiKeyCommand(VisualStudioExtensibility extensibility, FindingsService service, ApiKeyStore apiKeys) : Command(extensibility)
{
    public override CommandConfiguration CommandConfiguration => new("%MrSecScan.SetApiKey.DisplayName%")
    {
        Icon = new(ImageMoniker.KnownValues.Key, IconSettings.IconAndText),
    };

    public override async Task ExecuteCommandAsync(IClientContext context, CancellationToken cancellationToken)
    {
        await CommandHelpers.RunAsync(this.Extensibility, async ct =>
        {
            var settings = await service.LoadSettingsAsync(ct);
            if (string.IsNullOrWhiteSpace(settings.ServerUrl))
            {
                throw new UserMessageException($"Set serverUrl in {ExtensionSettings.RelativePath} first (Extensions | mrSecScan | Edit settings).");
            }

            var key = await this.Extensibility.Shell().ShowPromptAsync(
                $"API key for {settings.ServerUrl}. It is saved in the Windows Credential Manager for your user, not in the solution. Leave empty to remove the saved key.",
                InputPromptOptions.Default with { Title = "mrSecScan" },
                ct);
            if (key is null)
            {
                return;
            }

            if (string.IsNullOrWhiteSpace(key))
            {
                apiKeys.Delete(settings.ServerUrl);
                await this.Extensibility.Shell().ShowPromptAsync("The saved API key was removed.", PromptOptions.OK, ct);
                return;
            }

            apiKeys.Set(settings.ServerUrl, key.Trim());
            await this.Extensibility.Shell().ShowPromptAsync("API key saved.", PromptOptions.OK, ct);
        }, cancellationToken);
    }
}

internal static class CommandHelpers
{
    /// <summary>Runs a command and shows a user-facing failure in a message box rather than failing silently.</summary>
    public static async Task RunAsync(VisualStudioExtensibility extensibility, Func<CancellationToken, Task> action, CancellationToken cancellationToken)
    {
        try
        {
            await action(cancellationToken);
        }
        catch (Exception e) when (e is UserMessageException or System.ComponentModel.Win32Exception or IOException or UnauthorizedAccessException)
        {
            await extensibility.Shell().ShowPromptAsync(e.Message, PromptOptions.ErrorConfirm with { Title = "mrSecScan" }, cancellationToken);
        }
    }
}
