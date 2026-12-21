using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Api;
using MrSecScan.Server.Data;
using MrSecScan.Server.Ingestion;
using MrSecScan.Server.Regulatory;
using MrSecScan.Server.Vex;

namespace MrSecScan.Server.Reports;

public sealed record EvidencePack(string FileName, byte[] Content);

/// <summary>
/// Builds a zip with the evidence an auditor or market surveillance authority may ask for under the CRA (Annex VII
/// technical documentation, Annex I Part II vulnerability handling): the SBOM, VEX, the latest scan, findings and their
/// full triage history, metrics, third-party notices, reporting-clock cases and disclosure reports for the project.
/// A manifest lists every file with its SHA-256. Reporter names and email addresses are left out.
/// </summary>
public sealed class EvidencePackService(
    AppDbContext db,
    VexService vex,
    MetricsService metrics,
    RegulatoryCaseService cases,
    IOptions<VexOptions> vexOptions,
    CsafSigning signing,
    TimeProvider clock)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public async Task<EvidencePack?> BuildAsync(Guid projectId, CancellationToken ct)
    {
        var project = await db.Projects.AsNoTracking().FirstOrDefaultAsync(p => p.Id == projectId, ct).ConfigureAwait(false);
        if (project is null)
        {
            return null;
        }

        var now = clock.GetUtcNow();
        var files = new List<(string Name, byte[] Content)>();
        void Add(string name, string text) => files.Add((name, Encoding.UTF8.GetBytes(text)));

        var scan = await DefaultBranchScans.LatestAsync(db, project, requireSbom: false, ct).ConfigureAwait(false);
        if (scan is not null)
        {
            Add("scan/latest.sarif", scan.Sarif);
            if (scan.Sbom is not null)
            {
                Add("sbom/sbom.cdx.json", scan.Sbom);
                Add("sbom/NOTICE.txt", NoticeWriter.Write(project.Name, scan.Sbom, now));
            }
        }

        var vexInput = await vex.LoadAsync(projectId, ct).ConfigureAwait(false);
        if (vexInput is not null)
        {
            Add("vex/vex.cdx.json", CycloneDxVexWriter.Write(vexInput));
            Add("vex/vex.csaf.json", CsafVexWriter.Write(vexInput, vexOptions.Value));
        }

        var findings = await db.Findings.AsNoTracking().Where(f => f.ProjectId == projectId)
            .OrderBy(f => f.Kind).ThenBy(f => f.Path).ThenBy(f => f.Line).ToListAsync(ct).ConfigureAwait(false);
        Add("findings/findings.json", JsonSerializer.Serialize(findings.Select(Endpoints.ToDto), Json));
        Add("findings/findings.csv", Csv(
            ["id", "kind", "severity", "state", "engine", "rule", "title", "path", "line", "cwes", "purl", "first_seen", "last_seen", "introduced_commit", "fixed_commit", "duplicate_of", "youtrack"],
            findings.Select(f => new string?[]
            {
                f.Id.ToString(), f.Kind, f.Severity, f.State, f.Engine, f.RuleId, f.Title, f.Path, f.Line.ToString(CultureInfo.InvariantCulture),
                string.Join(' ', f.Cwes), f.Purl, Iso(f.FirstSeen), Iso(f.LastSeen), f.IntroducedCommit, f.FixedCommit, f.DuplicateOfId?.ToString(), f.YouTrackIssueId,
            })));

        var ids = findings.Select(f => f.Id).ToList();
        var events = await db.TriageEvents.AsNoTracking().Where(t => ids.Contains(t.FindingId))
            .OrderBy(t => t.At).ThenBy(t => t.Id).ToListAsync(ct).ConfigureAwait(false);
        Add("findings/triage-history.csv", Csv(
            ["finding_id", "at", "from_state", "to_state", "actor", "reason"],
            events.Select(e => new string?[] { e.FindingId.ToString(), Iso(e.At), e.FromState, e.ToState, e.Actor, e.Reason })));

        var projectMetrics = await metrics.ComputeAsync(projectId, 365, ct).ConfigureAwait(false);
        Add("metrics/metrics.json", JsonSerializer.Serialize(projectMetrics, Json));

        var caseIds = await db.RegulatoryCases.AsNoTracking().Where(c => c.ProjectId == projectId)
            .OrderBy(c => c.AwareAt).Select(c => c.Id).ToListAsync(ct).ConfigureAwait(false);
        var caseDtos = new List<CaseDto>();
        foreach (var id in caseIds)
        {
            if (await cases.GetAsync(id, ct).ConfigureAwait(false) is { } dto)
            {
                caseDtos.Add(dto);
            }
        }

        Add("regulatory/cases.json", JsonSerializer.Serialize(caseDtos, Json));

        var reports = await db.VulnerabilityReports.AsNoTracking().Where(r => r.ProjectId == projectId).OrderBy(r => r.ReceivedAt)
            .Select(r => new
            {
                r.TrackingId,
                r.ReceivedAt,
                r.UpdatedAt,
                r.Title,
                r.AffectedProduct,
                r.AffectedVersions,
                r.ReporterSeverity,
                r.ReportedActivelyExploited,
                r.Status,
                r.CreditAs,
            })
            .ToListAsync(ct).ConfigureAwait(false);
        Add("disclosure/reports.json", JsonSerializer.Serialize(reports, Json));

        var readmeFiles = files.Select(f => f.Name).ToList();
        if (signing.Signer is not null)
        {
            readmeFiles.Add("manifest.json.asc");
        }

        Add("README.md", Readme(project, scan, now, readmeFiles));

        var manifest = new
        {
            generator = $"mrSecScan {VexService.Version}",
            project = project.Name,
            projectId = project.Id,
            defaultBranch = project.DefaultBranch,
            commit = scan?.Commit,
            scanUploadedAt = scan?.UploadedAt,
            generatedAt = now,
            files = files.Select(f => new { path = f.Name, bytes = f.Content.Length, sha256 = Convert.ToHexStringLower(SHA256.HashData(f.Content)) }),
        };
        var manifestBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(manifest, Json));
        files.Add(("manifest.json", manifestBytes));
        if (signing.Signer is { } signer)
        {
            files.Add(("manifest.json.asc", Encoding.ASCII.GetBytes(signer.SignDetached(manifestBytes))));
        }

        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in files)
            {
                var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
                entry.LastWriteTime = now;
                await using var stream = entry.Open();
                await stream.WriteAsync(content, ct).ConfigureAwait(false);
            }
        }

        var safeName = new string(project.Name.Select(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_' or '.' ? ch : '-').ToArray());
        return new EvidencePack($"mrsecscan-evidence-{safeName}-{now:yyyyMMdd}.zip", buffer.ToArray());
    }

    private static string Readme(Project project, Scan? scan, DateTimeOffset now, IEnumerable<string> files)
    {
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture, $"# Security evidence pack: {project.Name}\n\n");
        sb.Append(CultureInfo.InvariantCulture, $"Generated {Iso(now)} by mrSecScan {VexService.Version}.\n");
        sb.Append(scan is null
            ? "\nNo scan of the default branch has been uploaded yet.\n"
            : string.Create(CultureInfo.InvariantCulture, $"\nLatest scan of `{project.DefaultBranch}`: commit `{scan.Commit ?? "unknown"}`, uploaded {Iso(scan.UploadedAt)} by {scan.UploadedBy}, engines: {string.Join(", ", scan.Engines)}.\n"));
        sb.Append("""

            | File | What it shows |
            |---|---|
            | `sbom/sbom.cdx.json` | Software bill of materials (CycloneDX 1.6), CRA Annex I Part II(1) |
            | `sbom/NOTICE.txt` | Third-party components by licence (add upstream copyright and NOTICE texts before shipping) |
            | `vex/vex.cdx.json`, `vex/vex.csaf.json` | Whether each known dependency vulnerability affects the product (CycloneDX VEX, CSAF 2.0 VEX) |
            | `scan/latest.sarif` | Raw results of the latest default-branch scan (SARIF 2.1.0) |
            | `findings/findings.json`, `.csv` | Every finding with its current state |
            | `findings/triage-history.csv` | Every state change: who, when, why (append-only audit trail) |
            | `metrics/metrics.json` | Open findings by severity, time to fix over the last 365 days |
            | `regulatory/cases.json` | CRA Article 14 / NIS2 Article 23 cases with deadlines and submission times |
            | `disclosure/reports.json` | Coordinated vulnerability disclosure reports for this product (reporter contact details removed) |
            | `manifest.json` | SHA-256 of every file in this pack |
            | `manifest.json.asc` | Detached OpenPGP signature of `manifest.json`, when `MrSecScan:Csaf` has a signing key |

            Files that do not apply (for example no SBOM uploaded) are left out.

            """);
        sb.Append("\nIncluded:\n\n");
        foreach (var f in files.Order(StringComparer.Ordinal))
        {
            sb.Append("- `").Append(f).Append("`\n");
        }

        return sb.ToString();
    }

    /// <summary>RFC 4180 CSV. Cells that a spreadsheet would run as a formula get a leading apostrophe.</summary>
    public static string Csv(IReadOnlyList<string> header, IEnumerable<string?[]> rows)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(rows);
        var sb = new StringBuilder();
        sb.AppendJoin(',', header.Select(Cell)).Append("\r\n");
        foreach (var row in rows)
        {
            sb.AppendJoin(',', row.Select(Cell)).Append("\r\n");
        }

        return sb.ToString();
    }

    private static string Cell(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        if (value[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
        {
            value = "'" + value;
        }

        return value.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : value;
    }

    private static string Iso(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
