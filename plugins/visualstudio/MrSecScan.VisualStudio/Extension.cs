using Microsoft.Extensions.DependencyInjection;
using Microsoft.VisualStudio.Extensibility;

namespace MrSecScan.VisualStudio;

/// <summary>Entry point of the mrSecScan extension.</summary>
[VisualStudioContribution]
internal sealed class MrSecScanExtension : Extension
{
    public override ExtensionConfiguration ExtensionConfiguration => new()
    {
        Metadata = new(
            id: "MrSecScan.VisualStudio.8f0b6f0e-7a3c-4c1f-9d55-3e2a0c6b1d42",
            version: this.ExtensionAssemblyVersion,
            publisherName: "mrSecScan contributors",
            displayName: "mrSecScan",
            description: "Shows mrSecScan SAST, dependency and licence findings in Visual Studio, with triage against the mrSecScan server."),
    };

    protected override void InitializeServices(IServiceCollection serviceCollection)
    {
        base.InitializeServices(serviceCollection);
        serviceCollection.AddSingleton<ApiKeyStore>();
        serviceCollection.AddSingleton<FindingsService>();
    }
}
