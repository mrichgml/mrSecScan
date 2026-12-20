using System.Globalization;
using System.Text;

namespace MrSecScan.Server.Regulatory;

/// <summary>
/// Plain-text drafts to copy into the authority's form (ENISA Single Reporting Platform for the CRA, the national
/// CSIRT or competent authority for NIS2), and a notice for impacted users. Headings follow the information the
/// legislation asks for at each stage; empty fields are marked so nothing is missed.
/// </summary>
public static class RegulatoryDrafts
{
    private const string Missing = "[to be completed]";

    public static string Build(RegulatoryCase c, string stage)
    {
        ArgumentNullException.ThrowIfNull(c);
        var sb = new StringBuilder();
        var vulnerability = c.Kind == CaseKinds.ActivelyExploitedVulnerability;
        var regulation = c.Regime == Regimes.Nis2 ? "NIS2 Directive (EU) 2022/2555, Article 23" : "Cyber Resilience Act (EU) 2024/2847, Article 14";
        if (stage == ReportStages.UsersInformed)
        {
            return UserNotice(c);
        }

        sb.Append(CultureInfo.InvariantCulture, $"{ReportStages.Label(stage)}: {CaseKinds.Label(c.Kind).ToLowerInvariant()}\n");
        sb.Append(CultureInfo.InvariantCulture, $"Under: {regulation}\n");
        if (c.AuthorityReference is not null)
        {
            sb.Append(CultureInfo.InvariantCulture, $"Reference: {c.AuthorityReference}\n");
        }

        sb.Append('\n');
        Field(sb, "Title", c.Title);
        Field(sb, "Product", c.ProductName + (c.ProductVersions is null ? string.Empty : $" ({c.ProductVersions})"));
        Field(sb, "Became aware", c.AwareAt.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture));
        if (vulnerability)
        {
            Field(sb, "CVE", c.CveId, optional: true);
            Field(sb, "EUVD", c.EuvdId, optional: true);
        }

        Field(sb, "Member states where the product is available", c.MemberStates);

        switch (stage)
        {
            case ReportStages.EarlyWarning:
                Field(sb, vulnerability ? "Vulnerability and exploitation details (summary)" : "Nature of the incident (summary)", c.Details);
                if (!vulnerability)
                {
                    Field(sb, "Suspected unlawful or malicious act", c.RootCause, optional: true);
                }

                break;
            case ReportStages.Notification:
                Field(sb, vulnerability ? "Vulnerability and exploitation details" : "Nature of the incident", c.Details);
                Field(sb, "Severity and impact (initial assessment)", c.SeverityAndImpact);
                if (vulnerability)
                {
                    Field(sb, "Nature of the exploit", c.NatureOfExploit, optional: true);
                }
                else
                {
                    Field(sb, "Likely threat or root cause", c.RootCause, optional: true);
                }

                Field(sb, "Corrective or mitigating measures taken", c.CorrectiveMeasure, optional: true);
                Field(sb, "Mitigations users can take", c.Mitigations);
                Field(sb, "Sensitivity of the information", "[state whether any of this information is sensitive]");
                break;
            case ReportStages.FinalReport:
                Field(sb, vulnerability ? "Description of the vulnerability" : "Detailed description of the incident", c.Details);
                Field(sb, "Severity and impact", c.SeverityAndImpact);
                if (vulnerability)
                {
                    Field(sb, "Malicious actor (if known)", c.MaliciousActor, optional: true);
                    Field(sb, "Nature of the exploit", c.NatureOfExploit, optional: true);
                    Field(sb, "Security update or other corrective measure", c.CorrectiveMeasure);
                    Field(sb, "Corrective measure available since",
                        c.CorrectiveMeasureAvailableAt?.ToUniversalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
                }
                else
                {
                    Field(sb, "Type of threat or root cause", c.RootCause);
                    Field(sb, "Mitigation measures applied and ongoing", c.Mitigations);
                    Field(sb, "Cross-border impact", c.MemberStates);
                }

                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(stage), stage, "Unknown stage.");
        }

        var due = ReportingClock.DueAt(c, stage);
        sb.Append('\n').Append("Deadline: ")
            .Append(due?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture) ?? "not started yet")
            .Append('\n');
        return sb.ToString();
    }

    private static string UserNotice(RegulatoryCase c)
    {
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture, $"Security notice: {c.Title}\n\n");
        sb.Append(CultureInfo.InvariantCulture, $"Affected product: {c.ProductName}{(c.ProductVersions is null ? string.Empty : " " + c.ProductVersions)}\n");
        if (c.CveId is not null)
        {
            sb.Append(CultureInfo.InvariantCulture, $"Identifier: {c.CveId}\n");
        }

        sb.Append('\n').Append(c.Kind == CaseKinds.ActivelyExploitedVulnerability
            ? "We have learned that a vulnerability in this product is being actively exploited.\n"
            : "We are dealing with a security incident that affects this product.\n");
        sb.Append("\nWhat happened\n").Append(c.Details ?? Missing).Append('\n');
        sb.Append("\nWhat you should do now\n").Append(c.Mitigations ?? Missing).Append('\n');
        sb.Append("\nFix\n").Append(c.CorrectiveMeasure ?? "We are working on a fix and will tell you when it is available.").Append('\n');
        return sb.ToString();
    }

    private static void Field(StringBuilder sb, string name, string? value, bool optional = false)
    {
        sb.Append(name).Append(": ").Append(string.IsNullOrWhiteSpace(value) ? (optional ? "not known" : Missing) : value.Trim()).Append('\n');
    }
}
