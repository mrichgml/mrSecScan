using System.Diagnostics;
using Microsoft.VisualStudio.Extensibility;
using Microsoft.VisualStudio.Extensibility.Documents;
using Microsoft.VisualStudio.Extensibility.Languages;
using Microsoft.VisualStudio.ProjectSystem.Query;
using Microsoft.VisualStudio.RpcContracts.DiagnosticManagement;
using Microsoft.VisualStudio.RpcContracts.OpenDocument;
using MrSecScan.VisualStudio.Core;
using Range = Microsoft.VisualStudio.RpcContracts.Utilities.Range;

namespace MrSecScan.VisualStudio;

/// <summary>
/// Holds the findings shown in Visual Studio, loads them (server, local scan or SARIF file), sends triage to the
/// server and puts open findings in the Error List, where double-clicking an entry opens the file at the line.
/// </summary>
internal sealed class FindingsService : IDisposable
{
    private static readonly TimeSpan ScanTimeout = TimeSpan.FromMinutes(30);

    private readonly VisualStudioExtensibility extensibility;
    private readonly ApiKeyStore apiKeys;
    private readonly HashSet<Uri> reportedFiles = [];
    private DiagnosticsReporter? diagnostics;
    private OutputChannel? output;
    private int busy;

    public FindingsService(VisualStudioExtensibility extensibility, ApiKeyStore apiKeys)
    {
        this.extensibility = extensibility;
        this.apiKeys = apiKeys;
    }

    public event EventHandler? Changed;

    public IReadOnlyList<Finding> Findings { get; private set; } = [];

    public string Status { get; private set; } = "No findings loaded. Refresh from the server, scan the solution, or load a SARIF file.";

    public bool IsBusy { get; private set; }

    public ExtensionSettings? Settings { get; private set; }

    /// <summary>Reads <c>.mrsecscan/visualstudio.json</c> for the open solution.</summary>
    public async Task<ExtensionSettings> LoadSettingsAsync(CancellationToken cancellationToken)
    {
        var solutions = await this.extensibility.Workspaces().QuerySolutionAsync(s => s.With(x => x.Directory), cancellationToken);
        var directory = solutions.FirstOrDefault()?.Directory;
        if (string.IsNullOrEmpty(directory))
        {
            throw new UserMessageException("Open a solution first: mrSecScan finds its settings and the repository root from the solution folder.");
        }

        this.Settings = ExtensionSettings.Load(directory);
        return this.Settings;
    }

    public Task RefreshFromServerAsync(CancellationToken cancellationToken) => this.RunAsync("Loading findings from the server", async ct =>
    {
        var settings = await this.LoadSettingsAsync(ct);
        using var client = this.CreateClient(settings);
        var findings = await client.FindingsAsync(settings.ProjectId!, cancellationToken: ct);
        await this.ShowAsync(findings, $"{findings.Count} open findings from the server.", ct);
    }, cancellationToken);

    public Task ScanSolutionAsync(CancellationToken cancellationToken) => this.RunAsync("Scanning", async ct =>
    {
        var settings = await this.LoadSettingsAsync(ct);
        var root = settings.RepositoryRoot!;
        var sarif = Path.Combine(Path.GetTempPath(), $"mrsecscan-vs-{Guid.NewGuid():N}.sarif");
        try
        {
            await this.WriteOutputAsync($"Running {settings.Cli} scan on {root}", ct);
            var exitCode = await this.RunCliAsync(settings.Cli, ScanCommand.Arguments(root, sarif, settings.Engines), root, ct);
            if (!ScanCommand.Succeeded(exitCode) || !File.Exists(sarif))
            {
                throw new UserMessageException($"mrsecscan scan failed (exit code {exitCode}). See the mrSecScan pane of the Output window.");
            }

            var local = SarifReader.Read(await File.ReadAllTextAsync(sarif, ct), root);
            await this.ShowAsync(await this.MergeWithServerAsync(settings, local, ct), $"{local.Count} findings from a local scan.", ct);
        }
        finally
        {
            File.Delete(sarif);
        }
    }, cancellationToken);

    public Task LoadSarifAsync(string path, CancellationToken cancellationToken) => this.RunAsync("Loading SARIF", async ct =>
    {
        var settings = await this.LoadSettingsAsync(ct);
        var local = SarifReader.Read(await File.ReadAllTextAsync(path, ct), settings.RepositoryRoot);
        await this.ShowAsync(await this.MergeWithServerAsync(settings, local, ct), $"{local.Count} findings from {Path.GetFileName(path)}.", ct);
    }, cancellationToken);

    /// <summary>Sends triage to the server and updates the finding in place.</summary>
    public async Task<Finding> TriageAsync(Finding finding, TriageRequest request, CancellationToken cancellationToken)
    {
        if (finding.Id is null)
        {
            throw new UserMessageException("This finding is not on the server yet. Upload the scan (for example from CI), then refresh.");
        }

        request = TriageStates.ForFinding(request, finding.Kind);
        var problems = TriageStates.Validate(request, DateOnly.FromDateTime(DateTime.Now), finding.Kind);
        if (problems.Count > 0)
        {
            throw new UserMessageException(string.Join(" ", problems));
        }

        var settings = this.Settings ?? await this.LoadSettingsAsync(cancellationToken);
        using var client = this.CreateClient(settings);
        var updated = await client.TriageAsync(finding.Id, request, cancellationToken);
        // Keep the local location: the server's path is the same, but a local scan may know the column.
        var merged = finding with
        {
            State = updated.State,
            StateReason = updated.StateReason,
            AcceptedRiskExpires = updated.AcceptedRiskExpires,
            YouTrackIssueId = updated.YouTrackIssueId,
            VexJustification = updated.VexJustification,
            IntroducedCommit = updated.IntroducedCommit,
            FixedCommit = updated.FixedCommit,
        };
        await this.ShowAsync(this.Findings.Select(f => f.Id == finding.Id ? merged : f).ToList(), $"{TriageStates.Label(merged.State)}: {merged.Title}", cancellationToken);
        return merged;
    }

    public async Task<IReadOnlyList<TriageEvent>> HistoryAsync(Finding finding, CancellationToken cancellationToken)
    {
        if (finding.Id is null || this.Settings is not { HasServer: true } settings)
        {
            return [];
        }

        using var client = this.CreateClient(settings);
        return await client.HistoryAsync(finding.Id, cancellationToken);
    }

    public async Task OpenAsync(Finding finding, CancellationToken cancellationToken)
    {
        var root = (this.Settings ?? await this.LoadSettingsAsync(cancellationToken)).RepositoryRoot!;
        var file = FileLocator.Resolve(root, finding.Path);
        if (file is null || !File.Exists(file))
        {
            throw new UserMessageException($"{finding.Path} is not in this repository ({root}).");
        }

        var line = Math.Max(0, finding.Line - 1);
        var range = new Range(line, 0, line, 0);
        await this.extensibility.Documents().OpenDocumentAsync(new Uri(file), new OpenDocumentOptions(range, range, null, false, true, null, null, null), cancellationToken);
    }

    public void Dispose()
    {
        this.diagnostics?.Dispose();
        this.output?.Dispose();
    }

    private ServerClient CreateClient(ExtensionSettings settings)
    {
        if (!settings.HasServer)
        {
            throw new UserMessageException($"No server is configured. Add serverUrl and projectId to {ExtensionSettings.RelativePath} (Extensions | mrSecScan | Edit settings).");
        }

        var key = this.apiKeys.Get(settings.ServerUrl!)
            ?? throw new UserMessageException("No API key for this server. Use Extensions | mrSecScan | Set API key, or set MRSECSCAN_API_KEY.");
        try
        {
            return new ServerClient(settings.ServerUrl!, key, settings.AllowHttp);
        }
        catch (ArgumentException e)
        {
            throw new UserMessageException(e.Message);
        }
    }

    private async Task<IReadOnlyList<Finding>> MergeWithServerAsync(ExtensionSettings settings, IReadOnlyList<Finding> local, CancellationToken cancellationToken)
    {
        if (!settings.HasServer || this.apiKeys.Get(settings.ServerUrl!) is null)
        {
            return local;
        }

        try
        {
            using var client = this.CreateClient(settings);
            var server = await client.FindingsAsync(settings.ProjectId!, state: null, includeDuplicates: true, cancellationToken: cancellationToken);
            return FindingMerger.Merge(local, server);
        }
        catch (Exception e) when (e is UserMessageException or ServerException or HttpRequestException
            || (e is TaskCanceledException && !cancellationToken.IsCancellationRequested))
        {
            await this.WriteOutputAsync("Could not match local results with the server, so they cannot be triaged: " + e.Message, cancellationToken);
            return local;
        }
    }

    private async Task<int> RunCliAsync(string cli, IReadOnlyList<string> arguments, string workingDirectory, CancellationToken cancellationToken)
    {
        // No shell: the CLI path and each argument are passed as they are.
        var start = new ProcessStartInfo(cli)
        {
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = new Process { StartInfo = start, EnableRaisingEvents = true };
        process.OutputDataReceived += (_, e) => this.WriteOutputLine(e.Data);
        process.ErrorDataReceived += (_, e) => this.WriteOutputLine(e.Data);
        try
        {
            process.Start();
        }
        catch (System.ComponentModel.Win32Exception e)
        {
            throw new UserMessageException($"Could not start '{cli}': {e.Message}. Install the mrsecscan CLI or set \"cli\" in {ExtensionSettings.RelativePath}.");
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(ScanTimeout);
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw new UserMessageException(cancellationToken.IsCancellationRequested ? "Scan cancelled." : "The scan took longer than 30 minutes and was stopped.");
        }

        return process.ExitCode;
    }

    private async Task RunAsync(string activity, Func<CancellationToken, Task> work, CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref this.busy, 1) == 1)
        {
            throw new UserMessageException("mrSecScan is already busy. Wait for the current task to finish.");
        }

        try
        {
            this.IsBusy = true;
            this.Status = activity + "...";
            this.Changed?.Invoke(this, EventArgs.Empty);
            await work(cancellationToken);
        }
        catch (Exception e) when (e is UserMessageException or ServerException or HttpRequestException or InvalidDataException
            or System.Text.Json.JsonException or IOException or UnauthorizedAccessException
            || (e is TaskCanceledException && !cancellationToken.IsCancellationRequested))
        {
            this.Status = e is TaskCanceledException ? "The server did not answer in time." : e.Message;
            if (e is UserMessageException)
            {
                throw;
            }

            throw new UserMessageException(this.Status, e);
        }
        finally
        {
            this.IsBusy = false;
            Volatile.Write(ref this.busy, 0);
            this.Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    private async Task ShowAsync(IReadOnlyList<Finding> findings, string status, CancellationToken cancellationToken)
    {
        this.Findings = findings;
        this.Status = status;
        await this.PublishDiagnosticsAsync(cancellationToken);
        this.Changed?.Invoke(this, EventArgs.Empty);
    }

    private async Task PublishDiagnosticsAsync(CancellationToken cancellationToken)
    {
        this.diagnostics ??= this.extensibility.Languages().GetDiagnosticsReporter(FindingPresentation.ProviderName);
        foreach (var uri in this.reportedFiles)
        {
            await this.diagnostics.ClearDiagnosticsAsync(uri, cancellationToken);
        }

        this.reportedFiles.Clear();
        var root = this.Settings?.RepositoryRoot;
        if (root is null)
        {
            return;
        }

        var entries = new List<DocumentDiagnostic>();
        foreach (var finding in FindingPresentation.ForEditor(this.Findings))
        {
            if (FileLocator.Resolve(root, finding.Path) is not { } file)
            {
                continue;
            }

            var uri = new Uri(file);
            this.reportedFiles.Add(uri);
            var line = Math.Max(0, finding.Line - 1);
            var column = Math.Max(0, (finding.Column ?? 1) - 1);
            entries.Add(new DocumentDiagnostic(uri, new Range(line, column, line, column), FindingPresentation.ErrorListText(finding))
            {
                ErrorCode = FindingPresentation.Code(finding),
                Severity = FindingPresentation.Level(finding.Severity) switch
                {
                    ErrorListLevel.Error => DiagnosticSeverity.Error,
                    ErrorListLevel.Warning => DiagnosticSeverity.Warning,
                    _ => DiagnosticSeverity.Information,
                },
                ProviderName = FindingPresentation.ProviderName,
            });
        }

        if (entries.Count > 0)
        {
            await this.diagnostics.ReportDiagnosticsAsync(entries, cancellationToken);
        }
    }

    private async Task WriteOutputAsync(string line, CancellationToken cancellationToken)
    {
        this.output ??= await this.extensibility.Views().Output.CreateOutputChannelAsync("mrSecScan", cancellationToken);
        await this.output.WriteLineAsync(line);
    }

    private void WriteOutputLine(string? line)
    {
        if (line is not null && this.output is not null)
        {
            _ = this.output.WriteLineAsync(line);
        }
    }
}

/// <summary>An error whose message is meant for the user as it is.</summary>
internal sealed class UserMessageException : Exception
{
    public UserMessageException(string message)
        : base(message)
    {
    }

    public UserMessageException(string message, Exception inner)
        : base(message, inner)
    {
    }
}
