using Microsoft.Extensions.Options;

namespace MrSecScan.Server.Notifications;

/// <summary>Sends the daily finding digest when <see cref="NotificationOptions.Digest"/> is on.</summary>
public sealed partial class DigestWorker(IServiceScopeFactory scopes, IOptionsMonitor<NotificationOptions> options, ILogger<DigestWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var minutes = options.CurrentValue.DigestCheckIntervalMinutes;
            if (minutes > 0 && options.CurrentValue.Digest)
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
            var dispatcher = scope.ServiceProvider.GetRequiredService<NotificationDispatcher>();
            if (!await dispatcher.DigestDueAsync(ct).ConfigureAwait(false))
            {
                return;
            }

            var sent = await dispatcher.SendDigestAsync(ct).ConfigureAwait(false);
            if (sent > 0)
            {
                LogSent(sent);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogFailure(ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Sent daily notification digest with {Count} finding(s)")]
    private partial void LogSent(int count);

    [LoggerMessage(Level = LogLevel.Error, Message = "Daily notification digest failed")]
    private partial void LogFailure(Exception ex);
}
