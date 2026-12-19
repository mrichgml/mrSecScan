namespace MrSecScan.Core.Model;

/// <summary>
/// Raises severity for weaknesses that commonly lead to exploitable vulnerabilities
/// (drawn from the CWE Top 25). Engines often rate these as mere warnings.
/// </summary>
public static class CweSeverity
{
    private static readonly HashSet<string> HighImpact = new(StringComparer.OrdinalIgnoreCase)
    {
        "CWE-22", "CWE-77", "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-119", "CWE-120", "CWE-121",
        "CWE-122", "CWE-125", "CWE-134", "CWE-190", "CWE-415", "CWE-416", "CWE-476", "CWE-502",
        "CWE-787", "CWE-788", "CWE-798",
    };

    public static Severity ApplyFloor(Severity severity, IEnumerable<string> cwes) =>
        severity < Severity.High && cwes.Any(HighImpact.Contains) ? Severity.High : severity;

    public static string Format(int cwe) => "CWE-" + cwe.ToString(System.Globalization.CultureInfo.InvariantCulture);
}
