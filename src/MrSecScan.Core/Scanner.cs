using System.Diagnostics;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Fingerprinting;
using MrSecScan.Core.Model;

namespace MrSecScan.Core;

/// <summary>Runs a set of engines over a directory and fingerprints the combined results.</summary>
public sealed class Scanner(IEnumerable<IEngineAdapter> engines)
{
    private readonly IReadOnlyList<IEngineAdapter> _engines = engines.ToList();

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

        var findings = new Fingerprinter(context.Root).Assign(runs.SelectMany(r => r.Findings));
        return new ScanResult(context.Root, started, DateTimeOffset.UtcNow, runs, findings);
    }
}
