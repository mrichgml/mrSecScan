using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using MrSecScan.Server.Data;
using MrSecScan.Server.Notifications;

namespace MrSecScan.Server.Disclosure;

/// <summary>What a reporter fills in. Lengths are enforced here and in the form.</summary>
public sealed record NewReport(
    string Title,
    string Description,
    string AffectedProduct,
    string? AffectedVersions,
    string ReporterSeverity,
    bool ActivelyExploited,
    string? ReporterName,
    string? ReporterEmail,
    string? CreditAs);

public sealed record SubmittedReport(string TrackingId, string AccessToken);

public sealed partial class ReportService(AppDbContext db, WebhookNotifier notifier, TimeProvider clock, ILogger<ReportService> logger)
{
    public const string ReporterActor = "reporter";
    private const string Alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // no 0/O or 1/I

    public async Task<SubmittedReport> SubmitAsync(NewReport input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        var now = clock.GetUtcNow();
        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)).Replace('+', '-').Replace('/', '_');
        var report = new VulnerabilityReport
        {
            TrackingId = "VR-" + RandomNumberGenerator.GetString(Alphabet, 8),
            AccessTokenHash = Hash(token),
            ReceivedAt = now,
            UpdatedAt = now,
            Title = input.Title.Trim(),
            Description = input.Description.Trim(),
            AffectedProduct = input.AffectedProduct.Trim(),
            AffectedVersions = Clean(input.AffectedVersions),
            ReporterSeverity = ReporterSeverities.All.Contains(input.ReporterSeverity) ? input.ReporterSeverity : "unknown",
            ReportedActivelyExploited = input.ActivelyExploited,
            ReporterName = Clean(input.ReporterName),
            ReporterEmail = Clean(input.ReporterEmail),
            CreditAs = Clean(input.CreditAs),
        };
        db.VulnerabilityReports.Add(report);
        db.VulnerabilityReportEvents.Add(new VulnerabilityReportEvent { ReportId = report.Id, ToStatus = ReportStatuses.Received, Actor = ReporterActor, At = now });
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        try
        {
            var flag = report.ReportedActivelyExploited ? " REPORTED AS ACTIVELY EXPLOITED (CRA Art. 14 clock may apply)." : string.Empty;
            await notifier.SendAsync(new NotificationEvent(
                "vulnerability_report.received",
                $"[mrSecScan] New vulnerability report {report.TrackingId} ({report.ReporterSeverity}): {report.Title}.{flag}",
                report.AffectedProduct, report.Id, report.Title, report.ReporterSeverity, string.Empty, 0, null, null), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or TaskCanceledException)
        {
            LogNotifyFailed(report.TrackingId, ex);
        }

        return new SubmittedReport(report.TrackingId, token);
    }

    /// <summary>The report if the tracking id and access token match; null otherwise (no hint which was wrong).</summary>
    public async Task<VulnerabilityReport?> FindForReporterAsync(string? trackingId, string? token, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(trackingId) || string.IsNullOrWhiteSpace(token) || trackingId.Length > 20 || token.Length > 100)
        {
            return null;
        }

        var id = trackingId.Trim().ToUpperInvariant();
        var report = await db.VulnerabilityReports.AsNoTracking().FirstOrDefaultAsync(r => r.TrackingId == id, ct).ConfigureAwait(false);
        return report is not null && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(report.AccessTokenHash), Encoding.ASCII.GetBytes(Hash(token.Trim())))
            ? report
            : null;
    }

    private static string Hash(string token) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    [LoggerMessage(Level = LogLevel.Warning, Message = "Notification for vulnerability report {TrackingId} failed")]
    private partial void LogNotifyFailed(string trackingId, Exception ex);
}
