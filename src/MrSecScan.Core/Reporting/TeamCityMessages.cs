using System.Globalization;
using System.Text;
using MrSecScan.Core.Model;

namespace MrSecScan.Core.Reporting;

/// <summary>
/// TeamCity service messages (https://www.jetbrains.com/help/teamcity/service-messages.html).
/// Printed to standard output, they show findings on the build's Code Inspection tab, record build
/// statistics for trend charts, and fail the build with a readable build problem. No TeamCity library is needed.
/// </summary>
public static class TeamCityMessages
{
    /// <summary>TeamCity sets this variable in every build; its presence switches TeamCity output on.</summary>
    public const string DetectionVariable = "TEAMCITY_VERSION";

    public const string StatisticPrefix = "mrsecscan.";

    /// <summary>Escapes a value per TeamCity's rules (| is the escape character).</summary>
    public static string Escape(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var builder = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            switch (c)
            {
                case '|': builder.Append("||"); break;
                case '\'': builder.Append("|'"); break;
                case '\n': builder.Append("|n"); break;
                case '\r': builder.Append("|r"); break;
                case '[': builder.Append("|["); break;
                case ']': builder.Append("|]"); break;
                default:
                    if (c > 127)
                    {
                        builder.Append("|0x").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        builder.Append(c);
                    }

                    break;
            }
        }

        return builder.ToString();
    }

    public static string Message(string name, params (string Key, string Value)[] attributes)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        var builder = new StringBuilder("##teamcity[").Append(name);
        foreach (var (key, value) in attributes)
        {
            builder.Append(' ').Append(key).Append("='").Append(Escape(value)).Append('\'');
        }

        return builder.Append(']').ToString();
    }

    /// <summary>All messages for a finished scan: inspections, statistics and artifacts to publish.</summary>
    public static IReadOnlyList<string> ForScan(ScanResult result, IReadOnlyList<string> artifactPaths)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(artifactPaths);
        var lines = new List<string>();

        foreach (var group in result.Findings.GroupBy(TypeId, StringComparer.Ordinal).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            var raw = group.First().Raw;
            var cwes = raw.Cwes.Count > 0 ? " (" + string.Join(", ", raw.Cwes) + ")" : string.Empty;
            lines.Add(Message("inspectionType",
                ("id", group.Key),
                ("name", Limit(raw.RuleId, 255)),
                ("category", Limit("mrSecScan " + KindName(raw.Kind) + ": " + raw.Engine, 255)),
                ("description", Limit(raw.RuleId + cwes + " reported by " + raw.Engine + ".", 4000))));
        }

        foreach (var finding in result.Findings)
        {
            var raw = finding.Raw;
            lines.Add(Message("inspection",
                ("typeId", TypeId(finding)),
                ("message", Limit($"[{raw.Severity.ToWireName()}] {raw.Message}", 4000)),
                ("file", Limit(raw.Location.Path, 4000)),
                ("line", raw.Location.StartLine.ToString(CultureInfo.InvariantCulture)),
                ("SEVERITY", InspectionSeverity(raw.Severity))));
        }

        lines.Add(Statistic("findings.total", result.Findings.Count));
        foreach (var severity in Enum.GetValues<Severity>())
        {
            lines.Add(Statistic("findings." + severity.ToWireName(), result.Findings.Count(f => f.Raw.Severity == severity)));
        }

        lines.Add(Statistic("findings.sast", result.Findings.Count(f => f.Raw.Kind == FindingKind.Sast)));
        lines.Add(Statistic("findings.dependency", result.Findings.Count(f => f.Raw.Kind == FindingKind.DependencyVulnerability)));
        lines.Add(Statistic("findings.licence", result.Findings.Count(f => f.Raw.Kind == FindingKind.Licence)));
        lines.Add(Statistic("components", result.Components.Count));

        foreach (var path in artifactPaths)
        {
            lines.Add("##teamcity[publishArtifacts '" + Escape(path) + "']");
        }

        return lines;
    }

    public static string Statistic(string key, int value) =>
        Message("buildStatisticValue", ("key", StatisticPrefix + key), ("value", value.ToString(CultureInfo.InvariantCulture)));

    /// <summary>A build problem; the identity keeps it stable across builds so TeamCity can track it.</summary>
    public static string BuildProblem(string description, string identity) =>
        Message("buildProblem", ("description", Limit(description, 4000)), ("identity", Limit(identity, 60)));

    /// <summary>Appends text to the build status shown in TeamCity, keeping TeamCity's own status text.</summary>
    public static string BuildStatusSuffix(string text) =>
        Message("buildStatus", ("text", "{build.status.text}; " + text));

    internal static string InspectionSeverity(Severity severity) => severity switch
    {
        Severity.Critical or Severity.High => "ERROR",
        Severity.Medium => "WARNING",
        Severity.Low => "WEAK WARNING",
        _ => "INFO",
    };

    private static string TypeId(Finding finding) => Limit(finding.Raw.Engine + ":" + finding.Raw.RuleId, 255);

    private static string KindName(FindingKind kind) => kind switch
    {
        FindingKind.DependencyVulnerability => "dependencies",
        FindingKind.Licence => "licences",
        _ => "code",
    };

    private static string Limit(string value, int max) => value.Length <= max ? value : value[..(max - 1)] + "…";
}
