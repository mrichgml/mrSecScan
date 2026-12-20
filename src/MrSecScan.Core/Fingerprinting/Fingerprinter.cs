using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;

namespace MrSecScan.Core.Fingerprinting;

/// <summary>
/// Gives each finding an identity that survives reformatting and line shifts.
/// Algorithm (v1, see docs/data-model.md):
///   snippetHash = sha256(normalised source line)
///   fingerprint = sha256("v1|" + ruleId + "|" + logicalLocation + "|" + path + "|" + snippetHash + "|" + n)
/// where n is the 0-based index among findings in the same scan that would otherwise collide.
/// The line number is deliberately excluded so that code moving within a file keeps its identity.
/// Licence findings use: sha256("v1|lic|" + manifest path + "|" + purl without version + "|" + expression).
/// Dependency vulnerabilities use: sha256("v1|dep|" + manifest path + "|" + purl without version + "|" + advisory id).
/// </summary>
public sealed partial class Fingerprinter(string root)
{
    private readonly Dictionary<string, string[]> _fileCache = new(StringComparer.Ordinal);

    public IReadOnlyList<Finding> Assign(IEnumerable<RawFinding> rawFindings)
    {
        var ordered = rawFindings
            .Select(f =>
            {
                var path = RepoPaths.Canonical(f.Location.Path);
                return path == f.Location.Path ? f : f with { Location = f.Location with { Path = path } };
            })
            .OrderBy(f => f.Location.Path, StringComparer.Ordinal)
            .ThenBy(f => f.Location.StartLine)
            .ThenBy(f => f.Location.StartColumn ?? 0)
            .ThenBy(f => f.Engine, StringComparer.Ordinal)
            .ThenBy(f => f.RuleId, StringComparer.Ordinal);

        var seen = new Dictionary<string, int>(StringComparer.Ordinal);
        var results = new List<Finding>();
        foreach (var raw in ordered)
        {
            string snippetHash;
            string baseKey;
            if (raw.Kind == FindingKind.DependencyVulnerability && raw.Dependency is { } dependency)
            {
                // Identity is the component (without version) plus advisory, per docs/data-model.md.
                snippetHash = string.Empty;
                baseKey = string.Join('|', "v1", "dep", raw.Location.Path, dependency.PurlWithoutVersion, raw.RuleId);
            }
            else if (raw.Kind == FindingKind.Licence && raw.Licence is { } licence)
            {
                snippetHash = string.Empty;
                baseKey = string.Join('|', "v1", "lic", raw.Location.Path, licence.PurlWithoutVersion, licence.Expression ?? "none");
            }
            else
            {
                snippetHash = Sha256(Normalise(ReadLine(raw.Location.Path, raw.Location.StartLine)));
                baseKey = string.Join('|', "v1", raw.RuleId, raw.Location.LogicalLocation ?? string.Empty, raw.Location.Path, snippetHash);
            }

            seen.TryGetValue(baseKey, out var index);
            seen[baseKey] = index + 1;
            results.Add(new Finding(raw, Sha256(baseKey + "|" + index.ToString(System.Globalization.CultureInfo.InvariantCulture)), snippetHash));
        }

        return results;
    }

    /// <summary>Strips comments and all whitespace so formatting changes don't alter the hash.</summary>
    public static string Normalise(string line)
    {
        var withoutBlockComments = BlockComment().Replace(line, string.Empty);
        var lineCommentIndex = withoutBlockComments.IndexOf("//", StringComparison.Ordinal);
        var code = lineCommentIndex >= 0 ? withoutBlockComments[..lineCommentIndex] : withoutBlockComments;
        return Whitespace().Replace(code, string.Empty);
    }

    public static string Sha256(string value) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private string ReadLine(string relativePath, int line)
    {
        if (!_fileCache.TryGetValue(relativePath, out var lines))
        {
            var full = Path.Combine(root, relativePath.Replace('/', Path.DirectorySeparatorChar));
            lines = File.Exists(full) ? File.ReadAllLines(full) : [];
            _fileCache[relativePath] = lines;
        }

        return line >= 1 && line <= lines.Length ? lines[line - 1] : string.Empty;
    }

    [GeneratedRegex(@"/\*.*?\*/")]
    private static partial Regex BlockComment();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Whitespace();
}
