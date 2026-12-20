using System.Diagnostics;
using System.Globalization;
using System.Runtime.Serialization;
using Microsoft.VisualStudio.Extensibility;
using Microsoft.VisualStudio.Extensibility.Shell;
using Microsoft.VisualStudio.Extensibility.Shell.FileDialog;
using Microsoft.VisualStudio.Extensibility.UI;
using MrSecScan.VisualStudio.Core;

namespace MrSecScan.VisualStudio;

/// <summary>Data context of the mrSecScan tool window (Remote UI: every bound member is a [DataMember]).</summary>
[DataContract]
internal sealed class FindingsViewModel : NotifyPropertyChangedObject, IDisposable
{
    private readonly VisualStudioExtensibility extensibility;
    private readonly FindingsService service;
    private IReadOnlyList<Finding> shown = [];
    private int selectedIndex = -1;
    private bool showTriaged;
    private int severityFilterIndex;
    private int engineFilterIndex;
    private string status = "";
    private bool isBusy;
    private string detailTitle = "";
    private string detailMeta = "";
    private string detailGuidance = "";
    private string detailHistory = "";
    private bool hasSelection;
    private bool canTriage;
    private bool canJustify;
    private int triageStateIndex;
    private int justificationIndex;
    private string triageReason = "";
    private string triageExpires = "";
    private string triageMessage = "";
    private string selectedEngine = FindingFilters.All;
    private bool updatingFilters;

    public FindingsViewModel(VisualStudioExtensibility extensibility, FindingsService service)
    {
        this.extensibility = extensibility;
        this.service = service;
        this.RefreshCommand = new AsyncCommand((_, ct) => this.GuardAsync(this.service.RefreshFromServerAsync, ct));
        this.ScanCommand = new AsyncCommand((_, ct) => this.GuardAsync(this.service.ScanSolutionAsync, ct));
        this.LoadSarifCommand = new AsyncCommand((_, ct) => this.GuardAsync(this.LoadSarifAsync, ct));
        this.OpenCommand = new AsyncCommand((_, ct) => this.GuardAsync(this.OpenSelectedAsync, ct));
        this.OpenLinkCommand = new AsyncCommand((parameter, _) =>
        {
            OpenLink((parameter as LinkRow)?.Url);
            return Task.CompletedTask;
        });
        this.ApplyTriageCommand = new AsyncCommand((_, ct) => this.ApplyTriageAsync(ct));
        this.service.Changed += this.OnServiceChanged;
        this.OnServiceChanged(this, EventArgs.Empty);
    }

    [DataMember]
    public ObservableList<FindingRow> Rows { get; } = [];

    [DataMember]
    public ObservableList<LinkRow> Links { get; } = [];

    [DataMember]
    public IReadOnlyList<string> TriageStateLabels { get; } = TriageStates.Manual.Select(TriageStates.Label).ToList();

    [DataMember]
    public IReadOnlyList<string> SeverityFilterLabels { get; } =
        ["All", "critical", "high", "medium", "low", "info"];

    [DataMember]
    public ObservableList<string> EngineFilterLabels { get; } = ["All"];

    [DataMember]
    public IReadOnlyList<string> JustificationLabels { get; } = ["None", .. VexJustifications.All];

    [DataMember]
    public IAsyncCommand RefreshCommand { get; }

    [DataMember]
    public IAsyncCommand ScanCommand { get; }

    [DataMember]
    public IAsyncCommand LoadSarifCommand { get; }

    [DataMember]
    public IAsyncCommand OpenCommand { get; }

    [DataMember]
    public IAsyncCommand OpenLinkCommand { get; }

    [DataMember]
    public IAsyncCommand ApplyTriageCommand { get; }

    [DataMember]
    public int SelectedIndex
    {
        get => this.selectedIndex;
        set
        {
            if (this.SetProperty(ref this.selectedIndex, value))
            {
                _ = this.ShowDetailsAsync();
            }
        }
    }

    [DataMember]
    public bool ShowTriaged
    {
        get => this.showTriaged;
        set
        {
            if (this.SetProperty(ref this.showTriaged, value))
            {
                this.OnServiceChanged(this, EventArgs.Empty);
            }
        }
    }

    [DataMember]
    public int SeverityFilterIndex
    {
        get => this.severityFilterIndex;
        set
        {
            if (this.SetProperty(ref this.severityFilterIndex, value) && !this.updatingFilters)
            {
                this.OnServiceChanged(this, EventArgs.Empty);
            }
        }
    }

    [DataMember]
    public int EngineFilterIndex
    {
        get => this.engineFilterIndex;
        set
        {
            if (this.SetProperty(ref this.engineFilterIndex, value))
            {
                this.selectedEngine = value > 0 && value < this.EngineFilterLabels.Count ? this.EngineFilterLabels[value] : FindingFilters.All;
                if (!this.updatingFilters)
                {
                    this.OnServiceChanged(this, EventArgs.Empty);
                }
            }
        }
    }

    [DataMember]
    public string Status { get => this.status; set => this.SetProperty(ref this.status, value); }

    [DataMember]
    public bool IsBusy { get => this.isBusy; set => this.SetProperty(ref this.isBusy, value); }

    [DataMember]
    public string DetailTitle { get => this.detailTitle; set => this.SetProperty(ref this.detailTitle, value); }

    [DataMember]
    public string DetailMeta { get => this.detailMeta; set => this.SetProperty(ref this.detailMeta, value); }

    [DataMember]
    public string DetailGuidance { get => this.detailGuidance; set => this.SetProperty(ref this.detailGuidance, value); }

    [DataMember]
    public string DetailHistory { get => this.detailHistory; set => this.SetProperty(ref this.detailHistory, value); }

    [DataMember]
    public bool HasSelection { get => this.hasSelection; set => this.SetProperty(ref this.hasSelection, value); }

    [DataMember]
    public bool CanTriage { get => this.canTriage; set => this.SetProperty(ref this.canTriage, value); }

    /// <summary>True when the selected finding is a dependency vulnerability, so the VEX justification control is shown.</summary>
    [DataMember]
    public bool CanJustify { get => this.canJustify; set => this.SetProperty(ref this.canJustify, value); }

    [DataMember]
    public int TriageStateIndex
    {
        get => this.triageStateIndex;
        set
        {
            if (this.SetProperty(ref this.triageStateIndex, value))
            {
                this.RefreshJustificationEnabled();
            }
        }
    }

    [DataMember]
    public int JustificationIndex { get => this.justificationIndex; set => this.SetProperty(ref this.justificationIndex, value); }

    [DataMember]
    public string TriageReason { get => this.triageReason; set => this.SetProperty(ref this.triageReason, value); }

    /// <summary>Expiry date for accepted risk, as yyyy-MM-dd.</summary>
    [DataMember]
    public string TriageExpires { get => this.triageExpires; set => this.SetProperty(ref this.triageExpires, value); }

    [DataMember]
    public string TriageMessage { get => this.triageMessage; set => this.SetProperty(ref this.triageMessage, value); }

    private Finding? Selected => this.selectedIndex >= 0 && this.selectedIndex < this.shown.Count ? this.shown[this.selectedIndex] : null;

    public void Dispose() => this.service.Changed -= this.OnServiceChanged;

    private static void OpenLink(Uri? url)
    {
        // Only the https links this extension builds (MITRE CWE, OSV) are opened.
        if (url is { Scheme: "https" } && (url.Host == "cwe.mitre.org" || url.Host == "osv.dev"))
        {
            Process.Start(new ProcessStartInfo(url.AbsoluteUri) { UseShellExecute = true })?.Dispose();
        }
    }

    private void OnServiceChanged(object? sender, EventArgs e)
    {
        var previous = this.Selected?.Fingerprint;
        this.RefreshEngineChoices();
        var severity = this.severityFilterIndex > 0 && this.severityFilterIndex < this.SeverityFilterLabels.Count
            ? this.SeverityFilterLabels[this.severityFilterIndex]
            : FindingFilters.All;
        this.shown = FindingFilters.Apply(this.service.Findings, this.showTriaged, severity, this.selectedEngine);
        this.Rows.Clear();
        this.Rows.AddRange(this.shown.Select(FindingRow.From));
        this.Status = this.service.Status;
        this.IsBusy = this.service.IsBusy;
        var index = previous is null ? -1 : this.shown.ToList().FindIndex(f => f.Fingerprint == previous);
        this.selectedIndex = -1;
        this.SelectedIndex = index;
        if (index < 0)
        {
            _ = this.ShowDetailsAsync();
        }
    }

    private async Task ShowDetailsAsync()
    {
        var finding = this.Selected;
        this.Links.Clear();
        this.TriageMessage = "";
        this.DetailHistory = "";
        if (finding is null)
        {
            this.HasSelection = false;
            this.CanTriage = false;
            this.CanJustify = false;
            this.JustificationIndex = 0;
            this.DetailTitle = "";
            this.DetailMeta = "";
            this.DetailGuidance = "";
            return;
        }

        this.HasSelection = true;
        this.DetailTitle = finding.Title;
        var meta = $"{finding.Severity.ToWire()} · {finding.Engine} · {finding.RuleId} · {FindingPresentation.Location(finding)} · {TriageStates.Label(finding.State)}";
        if (finding.StateReason is { Length: > 0 } reason)
        {
            meta += $" ({reason})";
        }

        if (finding.AcceptedRiskExpires is { Length: > 0 } expires)
        {
            meta += $" · expires {expires}";
        }

        if (finding.VexJustification is { Length: > 0 } justification)
        {
            meta += $" · VEX {justification}";
        }

        if (finding.YouTrackIssueId is { Length: > 0 } issue)
        {
            meta += $" · YouTrack {issue}";
        }

        if (finding.IntroducedCommit is { Length: > 0 } introduced)
        {
            meta += $" · introduced {introduced}";
        }

        if (finding.FixedCommit is { Length: > 0 } fixedIn)
        {
            meta += $" · fixed in {fixedIn}";
        }

        this.DetailMeta = meta;
        this.DetailGuidance = FixGuidance.Summary(finding);
        foreach (var cwe in finding.Cwes)
        {
            if (FixGuidance.CweUrl(cwe) is { } url)
            {
                this.Links.Add(new LinkRow(cwe, url));
            }
        }

        if (FixGuidance.AdvisoryUrl(finding) is { } advisory)
        {
            this.Links.Add(new LinkRow(finding.RuleId + " on OSV", advisory));
        }

        this.CanTriage = finding.Id is not null && finding.State != TriageStates.Fixed;
        var stateIndex = TriageStates.Manual.ToList().IndexOf(finding.State);
        this.TriageStateIndex = stateIndex < 0 ? 0 : stateIndex;
        this.RefreshJustificationEnabled();
        this.TriageReason = finding.StateReason ?? "";
        this.TriageExpires = finding.AcceptedRiskExpires ?? DateTime.Today.AddDays(90).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var justificationIndex = finding.VexJustification is { Length: > 0 } current
            ? VexJustifications.All.ToList().IndexOf(current) + 1
            : 0;
        this.JustificationIndex = justificationIndex < 1 ? 0 : justificationIndex;
        if (finding.Id is null)
        {
            this.TriageMessage = "Local result: the server does not know this finding yet, so it cannot be triaged.";
            return;
        }

        try
        {
            var history = await this.service.HistoryAsync(finding, CancellationToken.None);
            this.DetailHistory = string.Join(Environment.NewLine, history.Select(h =>
                $"{h.At}  {h.Actor}: {TriageStates.Label(h.FromState ?? "")} → {TriageStates.Label(h.ToState)}{(string.IsNullOrEmpty(h.Reason) ? "" : " (" + h.Reason + ")")}"));
        }
        catch (Exception ex) when (ex is ServerException or HttpRequestException or TaskCanceledException or UserMessageException)
        {
            this.DetailHistory = "History not available: " + ex.Message;
        }
    }

    private async Task ApplyTriageAsync(CancellationToken cancellationToken)
    {
        if (this.Selected is not { } finding)
        {
            return;
        }

        var state = TriageStates.Manual[Math.Clamp(this.TriageStateIndex, 0, TriageStates.Manual.Count - 1)];
        DateOnly? expires = null;
        if (state == TriageStates.AcceptedRisk)
        {
            if (!DateOnly.TryParseExact(this.TriageExpires.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
            {
                this.TriageMessage = "Enter the expiry date as yyyy-mm-dd.";
                return;
            }

            expires = date;
        }

        var reason = string.IsNullOrWhiteSpace(this.TriageReason) ? null : this.TriageReason.Trim();
        var justification = finding.IsDependency
            && TriageStates.JustificationStates.Contains(state)
            && this.JustificationIndex > 0
            && this.JustificationIndex < this.JustificationLabels.Count
            ? this.JustificationLabels[this.JustificationIndex]
            : null;
        try
        {
            var updated = await this.service.TriageAsync(finding, new TriageRequest(state, reason, expires, justification), cancellationToken);
            this.TriageMessage = $"Saved: {TriageStates.Label(updated.State)}.";
        }
        catch (Exception ex) when (ex is UserMessageException or ServerException or HttpRequestException or TaskCanceledException)
        {
            this.TriageMessage = ex.Message;
        }
    }

    private async Task LoadSarifAsync(CancellationToken cancellationToken)
    {
        var options = new FileDialogOptions
        {
            Title = "Load SARIF results",
            Filters = new DialogFilters([new("SARIF files", "*.sarif", "*.sarif.json", "*.json")]),
        };
        var path = await this.extensibility.Shell().ShowOpenFileDialogAsync(options, cancellationToken);
        if (path is not null)
        {
            await this.service.LoadSarifAsync(path, cancellationToken);
        }
    }

    private void RefreshEngineChoices()
    {
        var engines = FindingFilters.Engines(this.service.Findings.Where(f => this.showTriaged || f.IsOpen));
        this.EngineFilterLabels.Clear();
        this.EngineFilterLabels.Add("All");
        foreach (var engine in engines)
        {
            this.EngineFilterLabels.Add(engine);
        }

        var index = 0;
        if (!string.Equals(this.selectedEngine, FindingFilters.All, StringComparison.OrdinalIgnoreCase))
        {
            var found = engines.ToList().FindIndex(e => e == this.selectedEngine);
            index = found < 0 ? 0 : found + 1;
        }

        if (index == 0)
        {
            this.selectedEngine = FindingFilters.All;
        }

        this.updatingFilters = true;
        try
        {
            this.engineFilterIndex = -1;
            this.EngineFilterIndex = index;
        }
        finally
        {
            this.updatingFilters = false;
        }
    }

    private void RefreshJustificationEnabled()
    {
        var finding = this.Selected;
        var state = TriageStates.Manual[Math.Clamp(this.TriageStateIndex, 0, TriageStates.Manual.Count - 1)];
        this.CanJustify = finding is { IsDependency: true } && TriageStates.JustificationStates.Contains(state);
    }

    private Task OpenSelectedAsync(CancellationToken cancellationToken) =>
        this.Selected is { } finding ? this.service.OpenAsync(finding, cancellationToken) : Task.CompletedTask;

    private async Task GuardAsync(Func<CancellationToken, Task> action, CancellationToken cancellationToken)
    {
        try
        {
            await action(cancellationToken);
        }
        catch (UserMessageException e)
        {
            this.Status = e.Message;
        }
    }
}

/// <summary>One row of the findings list.</summary>
[DataContract]
internal sealed class FindingRow
{
    [DataMember]
    public string Severity { get; init; } = "";

    [DataMember]
    public string Title { get; init; } = "";

    [DataMember]
    public string Location { get; init; } = "";

    [DataMember]
    public string State { get; init; } = "";

    [DataMember]
    public string Engine { get; init; } = "";

    public static FindingRow From(Finding finding) => new()
    {
        Severity = finding.Severity.ToWire(),
        Title = finding.Title,
        Location = FindingPresentation.Location(finding),
        State = TriageStates.Label(finding.State),
        Engine = finding.Engine,
    };
}

/// <summary>A reference link (CWE or advisory) shown under the details.</summary>
[DataContract]
internal sealed class LinkRow(string text, Uri url)
{
    [DataMember]
    public string Text { get; } = text;

    public Uri Url { get; } = url;
}
