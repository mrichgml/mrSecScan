using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MrSecScan.Server.Data;
using MrSecScan.Server.Disclosure;
using MrSecScan.Server.Ingestion;

namespace MrSecScan.Server.Vex;

/// <summary>One CSAF VEX document published in the provider directory.</summary>
public sealed record PublishedCsaf(
    string RelativePath,
    string Json,
    string Sha256,
    string? Signature,
    DateTimeOffset InitialRelease,
    DateTimeOffset CurrentRelease);

/// <summary>
/// Builds the CSAF provider directory from each project's current VEX. Document bytes stay the same until a
/// default-branch scan or a dependency triage event changes the published state, so signatures stay stable.
/// </summary>
public sealed class CsafProviderService(
    AppDbContext db,
    VexService vex,
    IOptions<VexOptions> vexOptions,
    IOptions<PortalOptions> portal,
    CsafSigning signing)
{
    private static readonly JsonSerializerOptions MetadataJsonOptions = new() { WriteIndented = true };

    /// <summary>Public https root, or null when the provider is not published.</summary>
    public string? PublicRoot
    {
        get
        {
            var options = portal.Value;
            if (!options.Enabled
                || !Uri.TryCreate(options.PublicUrl, UriKind.Absolute, out var uri)
                || uri.Scheme != Uri.UriSchemeHttps)
            {
                return null;
            }

            return uri.AbsoluteUri.TrimEnd('/');
        }
    }

    public async Task<IReadOnlyList<PublishedCsaf>> ListAsync(CancellationToken cancellationToken)
    {
        if (PublicRoot is null)
        {
            return [];
        }

        var projects = await db.Projects.AsNoTracking().OrderBy(p => p.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        var published = new List<PublishedCsaf>();
        foreach (var project in projects)
        {
            var document = await BuildAsync(project, cancellationToken).ConfigureAwait(false);
            if (document is not null)
            {
                published.Add(document);
            }
        }

        return published;
    }

    public string MetadataJson(IReadOnlyList<PublishedCsaf> documents)
    {
        var root = PublicRoot ?? throw new InvalidOperationException("The CSAF provider is not published.");
        var last = documents.Count == 0
            ? DateTimeOffset.UnixEpoch
            : documents.Max(d => d.CurrentRelease);
        var signer = signing.Signer;
        var metadata = new JsonObject
        {
            ["canonical_url"] = root + "/.well-known/csaf/provider-metadata.json",
            ["last_updated"] = CycloneDxVexWriter.Timestamp(last),
            ["list_on_CSAF_aggregators"] = true,
            ["mirror_on_CSAF_aggregators"] = true,
            ["metadata_version"] = "2.0",
            ["publisher"] = new JsonObject
            {
                ["category"] = vexOptions.Value.PublisherCategory,
                ["name"] = vexOptions.Value.PublisherName,
                ["namespace"] = vexOptions.Value.PublisherNamespace,
            },
            ["role"] = signer is null ? "csaf_provider" : "csaf_trusted_provider",
            ["distributions"] = new JsonArray
            {
                new JsonObject { ["directory_url"] = root + "/.well-known/csaf/" },
            },
        };
        if (signer is not null)
        {
            metadata["public_openpgp_keys"] = new JsonArray
            {
                new JsonObject
                {
                    ["fingerprint"] = signer.Fingerprint,
                    ["url"] = root + "/.well-known/csaf/openpgp/" + signer.Fingerprint + ".asc",
                },
            };
        }

        return CsafVexWriter.SortKeys(metadata).ToJsonString(MetadataJsonOptions);
    }

    public static string IndexTxt(IReadOnlyList<PublishedCsaf> documents) =>
        string.Join('\n', documents.Select(d => d.RelativePath).Order(StringComparer.Ordinal)) + (documents.Count == 0 ? string.Empty : "\n");

    public static string ChangesCsv(IReadOnlyList<PublishedCsaf> documents)
    {
        var lines = documents
            .OrderByDescending(d => d.CurrentRelease)
            .ThenBy(d => d.RelativePath, StringComparer.Ordinal)
            .Select(d => $"\"{d.RelativePath}\",\"{CycloneDxVexWriter.Timestamp(d.CurrentRelease)}\"");
        var text = string.Join('\n', lines);
        return documents.Count == 0 ? string.Empty : text + "\n";
    }

    public static string HashFile(PublishedCsaf document) =>
        document.Sha256 + " " + Path.GetFileName(document.RelativePath) + "\n";

    private async Task<PublishedCsaf?> BuildAsync(Project project, CancellationToken cancellationToken)
    {
        var scans = await db.Scans.AsNoTracking().Where(s => s.ProjectId == project.Id)
            .OrderBy(s => s.UploadedAt).ThenBy(s => s.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
        var defaultScans = scans.Where(s => BranchNames.Same(s.Branch, project.DefaultBranch)).ToList();
        if (defaultScans.Count == 0)
        {
            return null;
        }

        var input = await vex.LoadAsync(project.Id, cancellationToken).ConfigureAwait(false);
        if (input is null)
        {
            return null;
        }

        var findingIds = input.Findings.Select(f => f.Id).ToList();
        var triageTimes = findingIds.Count == 0
            ? []
            : await db.TriageEvents.AsNoTracking().Where(t => findingIds.Contains(t.FindingId))
                .Select(t => t.At).ToListAsync(cancellationToken).ConfigureAwait(false);

        // One revision per default-branch scan and per dependency triage event. CSAF integer versioning
        // requires every version from 1 to the current one in revision_history, with increasing dates.
        var events = defaultScans.Select(s => s.UploadedAt).Concat(triageTimes).OrderBy(t => t).ToList();
        var dates = new List<DateTimeOffset>(events.Count);
        DateTimeOffset? previous = null;
        foreach (var at in events)
        {
            var date = previous is { } last && at <= last ? last.AddSeconds(1) : at;
            dates.Add(date);
            previous = date;
        }

        var initial = dates[0];
        var current = dates[^1];
        var version = dates.Count.ToString(CultureInfo.InvariantCulture);
        var history = dates.Select((date, index) => (
            Number: (index + 1).ToString(CultureInfo.InvariantCulture),
            Date: CycloneDxVexWriter.Timestamp(date),
            Summary: index == 0 ? "Initial release." : "Updated from the current scan and triage state.")).ToList();

        var tracking = new CsafTracking(
            CsafVexWriter.PublishedTrackingId(project.Id),
            version,
            initial,
            current,
            history);
        var publishedInput = input with { Generated = current };
        var json = CsafVexWriter.Write(publishedInput, vexOptions.Value, tracking);
        var bytes = Encoding.UTF8.GetBytes(json);
        var year = initial.UtcDateTime.Year.ToString("0000", CultureInfo.InvariantCulture);
        var file = tracking.Id + ".json";
        var signer = signing.Signer;
        return new PublishedCsaf(
            year + "/" + file,
            json,
            Convert.ToHexStringLower(SHA256.HashData(bytes)),
            signer?.SignDetached(bytes),
            initial,
            current);
    }
}
