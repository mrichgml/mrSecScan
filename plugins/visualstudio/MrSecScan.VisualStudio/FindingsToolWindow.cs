using Microsoft.VisualStudio.Extensibility;
using Microsoft.VisualStudio.Extensibility.ToolWindows;
using Microsoft.VisualStudio.Extensibility.UI;
using Microsoft.VisualStudio.RpcContracts.RemoteUI;

namespace MrSecScan.VisualStudio;

/// <summary>The mrSecScan tool window, docked with the Error List.</summary>
[VisualStudioContribution]
internal sealed class FindingsToolWindow : ToolWindow
{
    /// <summary>The Error List tool window.</summary>
    private static readonly Guid ErrorList = new("D78612C7-9962-4B83-95D9-268046DAD23A");

    private readonly FindingsService service;
    private FindingsViewModel? viewModel;

    public FindingsToolWindow(VisualStudioExtensibility extensibility, FindingsService service)
        : base(extensibility)
    {
        this.service = service;
        this.Title = "mrSecScan";
    }

    public override ToolWindowConfiguration ToolWindowConfiguration => new()
    {
        Placement = ToolWindowPlacement.DockedTo(ErrorList),
        AllowAutoCreation = true,
    };

    public override Task InitializeAsync(CancellationToken cancellationToken)
    {
        this.viewModel = new FindingsViewModel(this.Extensibility, this.service);
        return Task.CompletedTask;
    }

    public override Task<IRemoteUserControl> GetContentAsync(CancellationToken cancellationToken) =>
        Task.FromResult<IRemoteUserControl>(new FindingsToolWindowControl(this.viewModel));

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            this.viewModel?.Dispose();
        }

        base.Dispose(disposing);
    }
}

/// <summary>Remote UI control; its XAML is FindingsToolWindowControl.xaml (embedded resource).</summary>
internal sealed class FindingsToolWindowControl(object? dataContext) : RemoteUserControl(dataContext)
{
}
