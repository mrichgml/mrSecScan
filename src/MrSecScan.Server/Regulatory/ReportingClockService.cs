using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;
using MrSecScan.Server.Notifications;

namespace MrSecScan.Server.Regulatory;

/// <summary>Settings for the reporting clock. Section <c>MrSecScan:ReportingClock</c>.</summary>
public sealed class ReportingClockOptions
{
    public const string Section = "MrSecScan:ReportingClock";

    /// <summary>How often deadlines are checked. 0 turns the background job off (use the API to run it).</summary>
    public int CheckIntervalMinutes { get; set; } = 5;

    /// <summary>Send a "due soon" alert this many hours before a deadline.</summary>
    public int WarnHoursBefore { get; set; } = 6;

    public TimeSpan WarnBefore => TimeSpan.FromHours(Math.Max(WarnHoursBefore, 0));
}

public sealed record ReportingClockResult(int DueSoon, int Overdue, IReadOnlyList<string> Errors);

/// <summary>Sends one webhook alert per case and stage when a deadline is close and again when it has passed.</summary>
public sealed class ReportingClockService(AppDbContext db, NotificationDispatcher notifier, IOptionsMonitor<ReportingClockOptions> options, TimeProvider clock)
{
    public async Task<ReportingClockResult> RunAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var warnBefore = options.CurrentValue.WarnBefore;
        var errors = new List<string>();
        int dueSoon = 0, overdue = 0;

        var cases = await db.RegulatoryCases.Where(c => c.ClosedAt == null).ToListAsync(ct).ConfigureAwait(false);
        foreach (var c in cases)
        {
            foreach (var stage in ReportingClock.EvaluateAll(c, now, warnBefore))
            {
                if (stage.State is not (StageStates.DueSoon or StageStates.Overdue))
                {
                    continue;
                }

                var key = $"{stage.Stage}:{stage.State}";
                if (c.SentAlerts.Contains(key))
                {
                    continue;
                }

                var text = stage.State == StageStates.Overdue
                    ? $"[mrSecScan] OVERDUE: {Describe(c)}: {ReportStages.Label(stage.Stage).ToLowerInvariant()} was due {stage.DueAt:yyyy-MM-dd HH:mm} UTC. Submit it now."
                    : $"[mrSecScan] Due soon: {Describe(c)}: {ReportStages.Label(stage.Stage).ToLowerInvariant()} is due {stage.DueAt:yyyy-MM-dd HH:mm} UTC.";
                try
                {
                    await notifier.SendAsync(Event(c, "regulatory_deadline." + stage.State, text, stage.Stage), ct).ConfigureAwait(false);
                    c.SentAlerts = [.. c.SentAlerts, key];
                    if (stage.State == StageStates.Overdue)
                    {
                        overdue++;
                    }
                    else
                    {
                        dueSoon++;
                    }
                }
                catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or TaskCanceledException)
                {
                    errors.Add($"Case {c.Id}: alert '{key}' not sent: {ex.Message}");
                }
            }
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return new ReportingClockResult(dueSoon, overdue, errors);
    }

    public static string Describe(RegulatoryCase c)
        => $"{Regulation(c)} {CaseKinds.Label(c.Kind).ToLowerInvariant()} \"{c.Title}\" in {c.ProductName}";

    public static string Regulation(RegulatoryCase c) => c.Regime == Regimes.Nis2 ? "NIS2" : "CRA";

    public static NotificationEvent Event(RegulatoryCase c, string name, string text, string stage)
        => new(name, text, c.ProductName, c.Id, c.Title, c.Kind, stage, 0, null, null);
}

/// <summary>Runs <see cref="ReportingClockService"/> every CheckIntervalMinutes.</summary>
public sealed partial class ReportingClockWorker(IServiceScopeFactory scopes, IOptionsMonitor<ReportingClockOptions> options, ILogger<ReportingClockWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var minutes = options.CurrentValue.CheckIntervalMinutes;
            if (minutes > 0)
            {
                try
                {
                    using var scope = scopes.CreateScope();
                    var result = await scope.ServiceProvider.GetRequiredService<ReportingClockService>().RunAsync(stoppingToken).ConfigureAwait(false);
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

    [LoggerMessage(Level = LogLevel.Warning, Message = "Reporting clock: {Error}")]
    private partial void LogError(string error);

    [LoggerMessage(Level = LogLevel.Error, Message = "Reporting clock check failed")]
    private partial void LogFailure(Exception ex);
}
