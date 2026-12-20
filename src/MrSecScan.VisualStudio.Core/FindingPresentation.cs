using System.Globalization;

namespace MrSecScan.VisualStudio.Core;

/// <summary>Error List level for a finding.</summary>
public enum ErrorListLevel
{
    Error,
    Warning,
    Message,
}

/// <summary>How a finding is shown in the Error List and the tool window.</summary>
public static class FindingPresentation
{
    public const string ProviderName = "mrSecScan";

    /// <summary>Critical and high are errors, medium a warning, low and info a message.</summary>
    public static ErrorListLevel Level(Severity severity) => severity switch
    {
        Severity.Critical or Severity.High => ErrorListLevel.Error,
        Severity.Medium => ErrorListLevel.Warning,
        _ => ErrorListLevel.Message,
    };

    /// <summary>One-line Error List text, for example <c>[high] SQL query built from user input (CWE-89)</c>.</summary>
    public static string ErrorListText(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        var text = $"[{finding.Severity.ToWire()}] {finding.Title}";
        if (finding.Cwes.Count > 0)
        {
            text += $" ({string.Join(", ", finding.Cwes)})";
        }

        if (finding.State != TriageStates.New)
        {
            text += $" - {TriageStates.Label(finding.State)}";
        }

        return text;
    }

    /// <summary>Error List code: the rule id, prefixed with the engine so rules from different engines stay apart.</summary>
    public static string Code(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        return string.IsNullOrEmpty(finding.Engine) ? finding.RuleId : $"{finding.Engine}:{finding.RuleId}";
    }

    /// <summary>Location column text for the tool window, for example <c>src/Db.cs:42</c>.</summary>
    public static string Location(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        if (string.IsNullOrEmpty(finding.Path))
        {
            return finding.Purl ?? "";
        }

        return string.Create(CultureInfo.InvariantCulture, $"{finding.Path}:{finding.Line}");
    }

    /// <summary>Findings worth marking in the editor: open ones, and not other engines' duplicates.</summary>
    public static IEnumerable<Finding> ForEditor(IEnumerable<Finding> findings) =>
        findings.Where(f => f.IsOpen && f.DuplicateOfId is null && !string.IsNullOrEmpty(f.Path));
}
