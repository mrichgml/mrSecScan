using System.Diagnostics;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Fingerprinting;
using MrSecScan.Core.Licensing;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;
using MrSecScan.Core.Sbom;

namespace MrSecScan.Core;

/// <summary>
/// Runs a set of engines over a directory, applies the licence policy to any components found,
/// and fingerprints the combined results.
/// </summary>
public sealed class Scanner(IEnumerable<IEngineAdapter> engines, LicenceEvaluator? licences = null, IProcessRunner? processes = null)
{
    private readonly IReadOnlyList<IEngineAdapter> _engines = engines.ToList();
    private readonly IProcessRunner _processes = processes ?? new ProcessRunner();

    public async Task<ScanResult> ScanAsync(ScanContext context, CancellationToken cancellationToken)
    {
        var started = DateTimeOffset.UtcNow;
        var runs = new List<EngineRun>();
        foreach (var engine in _engines)
        {
            if (!engine.IsAvailable())
            {
                runs.Add(new EngineRun(engine.Name, null, [], [$"{engine.Name} is not installed; skipped."], TimeSpan.Zero));
                continue;
            }

            var stopwatch = Stopwatch.StartNew();
            try
            {
                runs.Add(await engine.RunAsync(context, cancellationToken).ConfigureAwait(false));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                runs.Add(new EngineRun(engine.Name, null, [], [$"{engine.Name} failed: {ex.Message}"], stopwatch.Elapsed));
            }
        }

        var components = runs.SelectMany(r => r.Components ?? []).DistinctBy(c => c.Purl).ToList();
        if (licences is not null && runs.Any(r => r.Components is not null))
        {
            runs.Add(licences.Evaluate(components));
        }

        // System headers outside the checkout are not findings in this repository, and their paths differ by machine.
        var findings = new Fingerprinter(context.Root).Assign(
            runs.SelectMany(r => r.Findings).Where(f => MrSecScan.Core.Engines.RepoPaths.IsInsideRoot(f.Location.Path)));
        var graph = await new DependencyGraphCollector(_processes).CollectAsync(context.Root, cancellationToken).ConfigureAwait(false);
        return new ScanResult(context.Root, started, DateTimeOffset.UtcNow, runs, findings) { Graph = graph };
    }
}
