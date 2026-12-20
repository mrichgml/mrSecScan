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

public sealed record ReportUpdateResult(bool NotFound, Dictionary<string, string[]> Errors, ReportDto? Report);

public sealed partial class ReportService(AppDbContext db, NotificationDispatcher notifier, TimeProvider clock, ILogger<ReportService> logger)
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

    /// <summary>Reports for the security team, actively exploited first, then newest. <c>open</c> means received, triaging or accepted.</summary>
    public async Task<List<ReportSummaryDto>> ListAsync(string? status, CancellationToken ct)
    {
        var query = db.VulnerabilityReports.AsNoTracking();
        if (status == "open")
        {
            query = query.Where(r => r.Status == ReportStatuses.Received || r.Status == ReportStatuses.Triaging || r.Status == ReportStatuses.Accepted);
        }
        else if (!string.IsNullOrEmpty(status))
        {
            query = query.Where(r => r.Status == status);
        }

        return await query.OrderByDescending(r => r.ReportedActivelyExploited).ThenByDescending(r => r.ReceivedAt).Take(500)
            .Select(r => new ReportSummaryDto(r.Id, r.TrackingId, r.Title, r.AffectedProduct, r.ReporterSeverity, r.ReportedActivelyExploited,
                r.Status, r.ReceivedAt, r.UpdatedAt, r.ProjectId))
            .ToListAsync(ct).ConfigureAwait(false);
    }

    public async Task<ReportDto?> GetAsync(Guid id, CancellationToken ct)
    {
        var r = await db.VulnerabilityReports.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct).ConfigureAwait(false);
        if (r is null)
        {
            return null;
        }

        var history = await db.VulnerabilityReportEvents.Where(e => e.ReportId == id).OrderBy(e => e.At).ThenBy(e => e.Id)
            .Select(e => new ReportEventDto(e.FromStatus, e.ToStatus, e.Actor, e.NoteToReporter, e.InternalNote, e.At)).ToListAsync(ct).ConfigureAwait(false);
        return new ReportDto(r.Id, r.TrackingId, r.Title, r.Description, r.AffectedProduct, r.AffectedVersions, r.ReporterSeverity,
            r.ReportedActivelyExploited, r.ReporterName, r.ReporterEmail, r.CreditAs, r.Status, r.NoteToReporter, r.ProjectId,
            r.ReceivedAt, r.UpdatedAt, history);
    }

    /// <summary>Changes status, note to the reporter or project link; every change is recorded with the actor.</summary>
    public async Task<ReportUpdateResult> UpdateAsync(Guid id, ReportUpdateRequest request, string actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var errors = new Dictionary<string, string[]>();
        var report = await db.VulnerabilityReports.FindAsync([id], ct).ConfigureAwait(false);
        if (report is null)
        {
            return new ReportUpdateResult(true, errors, null);
        }

        if (request.Status is not null && !ReportStatuses.All.Contains(request.Status))
        {
            errors["status"] = [$"Status must be one of: {string.Join(", ", ReportStatuses.All)}."];
        }

        if (request.NoteToReporter?.Length > ReportLimits.Note || request.InternalNote?.Length > ReportLimits.Note)
        {
            errors["note"] = [$"Notes are limited to {ReportLimits.Note} characters."];
        }

        if (request.ProjectId is { } projectId && await db.Projects.FindAsync([projectId], ct).ConfigureAwait(false) is null)
        {
            errors["projectId"] = ["Unknown project."];
        }

        if (errors.Count > 0)
        {
            return new ReportUpdateResult(false, errors, null);
        }

        var now = clock.GetUtcNow();
        db.VulnerabilityReportEvents.Add(new VulnerabilityReportEvent
        {
            ReportId = report.Id,
            FromStatus = report.Status,
            ToStatus = request.Status ?? report.Status,
            Actor = actor,
            NoteToReporter = Clean(request.NoteToReporter),
            InternalNote = Clean(request.InternalNote),
            At = now,
        });
        report.Status = request.Status ?? report.Status;
        report.NoteToReporter = Clean(request.NoteToReporter) ?? report.NoteToReporter;
        report.ProjectId = request.ProjectId ?? report.ProjectId;
        report.UpdatedAt = now;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return new ReportUpdateResult(false, errors, await GetAsync(id, ct).ConfigureAwait(false));
    }

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    [LoggerMessage(Level = LogLevel.Warning, Message = "Notification for vulnerability report {TrackingId} failed")]
    private partial void LogNotifyFailed(string trackingId, Exception ex);
}
