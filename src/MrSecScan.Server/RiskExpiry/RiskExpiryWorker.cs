using Microsoft.Extensions.Options;

namespace MrSecScan.Server.RiskExpiry;

/// <summary>Runs <see cref="RiskExpiryService"/> every CheckIntervalMinutes.</summary>
public sealed partial class RiskExpiryWorker(IServiceScopeFactory scopes, IOptionsMonitor<RiskExpiryOptions> options, ILogger<RiskExpiryWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var minutes = options.CurrentValue.CheckIntervalMinutes;
            if (minutes > 0)
            {
                await RunOnceAsync(stoppingToken).ConfigureAwait(false);
            }

            try
            {
                await Task.Delay(TimeSpan.FromMinutes(Math.Max(minutes, 1)), stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private async Task RunOnceAsync(CancellationToken ct)
    {
        try
        {
            using var scope = scopes.CreateScope();
            var result = await scope.ServiceProvider.GetRequiredService<RiskExpiryService>().RunAsync(ct).ConfigureAwait(false);
            if (result.Expired + result.Warned > 0)
            {
                LogResult(result.Expired, result.Warned);
            }

            foreach (var error in result.Errors)
            {
                LogError(error);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogFailure(ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Accepted-risk check: {Expired} expired and reopened, {Warned} warned")]
    private partial void LogResult(int expired, int warned);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Accepted-risk check: {Error}")]
    private partial void LogError(string error);

    [LoggerMessage(Level = LogLevel.Error, Message = "Accepted-risk check failed")]
    private partial void LogFailure(Exception ex);
}
