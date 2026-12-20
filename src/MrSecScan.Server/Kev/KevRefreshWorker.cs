using Microsoft.Extensions.Options;

namespace MrSecScan.Server.Kev;

/// <summary>Runs <see cref="KevRefreshService"/> every RefreshIntervalHours.</summary>
public sealed partial class KevRefreshWorker(IServiceScopeFactory scopes, IOptionsMonitor<KevOptions> options, ILogger<KevRefreshWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var hours = options.CurrentValue.RefreshIntervalHours;
            if (hours > 0)
            {
                await RunOnceAsync(stoppingToken).ConfigureAwait(false);
            }

            try
            {
                await Task.Delay(TimeSpan.FromHours(Math.Max(hours, 1)), stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var scope = scopes.CreateScope();
            var result = await scope.ServiceProvider.GetRequiredService<KevRefreshService>().RunAsync(cancellationToken).ConfigureAwait(false);
            if (result.Error is not null)
            {
                LogError(result.Error);
                return;
            }

            LogResult(result.Entries, result.Flagged, result.Source);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogFailure(ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "KEV refresh: {Entries} CVEs, {Flagged} findings newly flagged, source {Source}")]
    private partial void LogResult(int entries, int flagged, string source);

    [LoggerMessage(Level = LogLevel.Warning, Message = "KEV refresh: {Error}")]
    private partial void LogError(string error);

    [LoggerMessage(Level = LogLevel.Error, Message = "KEV refresh failed")]
    private partial void LogFailure(Exception ex);
}
