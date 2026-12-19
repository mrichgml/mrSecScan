using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;

namespace MrSecScan.Server.Integrations.YouTrack;

/// <summary>Runs the YouTrack sync for every enabled project every SyncIntervalMinutes.</summary>
public sealed partial class YouTrackSyncWorker(IServiceScopeFactory scopes, IOptionsMonitor<YouTrackOptions> options, ILogger<YouTrackSyncWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var settings = options.CurrentValue;
            var interval = TimeSpan.FromMinutes(Math.Max(settings.SyncIntervalMinutes, 1));
            if (settings.IsConfigured && settings.SyncIntervalMinutes > 0)
            {
                await SyncAllAsync(stoppingToken).ConfigureAwait(false);
            }

            try
            {
                await Task.Delay(interval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private async Task SyncAllAsync(CancellationToken ct)
    {
        try
        {
            using var scope = scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var sync = scope.ServiceProvider.GetRequiredService<YouTrackSyncService>();
            foreach (var project in await db.Projects.Where(p => p.YouTrackProject != null).ToListAsync(ct).ConfigureAwait(false))
            {
                var result = await sync.SyncAsync(project, ct).ConfigureAwait(false);
                LogResult(project.Name, result.Created, result.Linked, result.PulledFromYouTrack, result.PushedToYouTrack, result.Errors.Count);
                foreach (var error in result.Errors)
                {
                    LogError(project.Name, error);
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogFailure(ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "YouTrack sync {Project}: {Created} created, {Linked} linked, {Pulled} pulled, {Pushed} pushed, {Errors} errors")]
    private partial void LogResult(string project, int created, int linked, int pulled, int pushed, int errors);

    [LoggerMessage(Level = LogLevel.Warning, Message = "YouTrack sync {Project}: {Error}")]
    private partial void LogError(string project, string error);

    [LoggerMessage(Level = LogLevel.Error, Message = "YouTrack sync failed")]
    private partial void LogFailure(Exception ex);
}
