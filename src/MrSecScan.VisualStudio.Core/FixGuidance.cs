using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace MrSecScan.VisualStudio.Core;

/// <summary>Builds the "how to fix" text shown for a finding. Uses only public, open references (MITRE CWE, OSV).</summary>
public static partial class FixGuidance
{
    [GeneratedRegex(@"CWE-(\d+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex CweNumber();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._:-]*$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex AdvisoryId();

    public static Uri? CweUrl(string cwe)
    {
        var match = CweNumber().Match(cwe ?? "");
        return match.Success
            ? new Uri(string.Create(CultureInfo.InvariantCulture, $"https://cwe.mitre.org/data/definitions/{int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture)}.html"))
            : null;
    }

    /// <summary>Advisory link for dependency findings, whose rule id is the OSV/GHSA/CVE id.</summary>
    public static Uri? AdvisoryUrl(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        return finding.Kind == "dependency_vuln" && AdvisoryId().IsMatch(finding.RuleId)
            ? new Uri("https://osv.dev/vulnerability/" + finding.RuleId)
            : null;
    }

    public static string Summary(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        var text = new StringBuilder();
        switch (finding.Kind)
        {
            case "dependency_vuln":
                text.Append(("Vulnerable dependency " + (finding.Purl ?? "")).Trim()).Append(". ");
                text.Append(finding.FixedVersions.Count > 0
                    ? $"Upgrade to {string.Join(" or ", finding.FixedVersions)}."
                    : "No fixed version is published yet; consider a workaround, or accept the risk with an expiry date.");
                break;
            case "licence":
                text.Append("Dependency licence is not allowed by the licence policy. Replace the component, get an exception added to the policy, or accept the risk.");
                break;
            default:
                text.Append(finding.Title);
                if (finding.Cwes.Count > 0)
                {
                    text.Append(" See ").Append(string.Join(", ", finding.Cwes)).Append(" for the weakness and its mitigations.");
                }

                break;
        }

        return text.ToString();
    }
}
