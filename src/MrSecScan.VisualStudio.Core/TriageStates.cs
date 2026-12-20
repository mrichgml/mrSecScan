namespace MrSecScan.VisualStudio.Core;

/// <summary>Triage states and the rules the server enforces (docs/server.md), checked here first for a clear message.</summary>
public static class TriageStates
{
    public const string New = "new";
    public const string Confirmed = "confirmed";
    public const string FalsePositive = "false_positive";
    public const string WontFix = "wont_fix";
    public const string AcceptedRisk = "accepted_risk";
    public const string Fixed = "fixed";
    public const string Reopened = "reopened";

    /// <summary>States a person can set. <c>fixed</c> and <c>reopened</c> come only from scans.</summary>
    public static IReadOnlyList<string> Manual { get; } = [New, Confirmed, FalsePositive, WontFix, AcceptedRisk];

    public static IReadOnlySet<string> Open { get; } = new HashSet<string>(StringComparer.Ordinal) { New, Confirmed, Reopened };

    /// <summary>States that may carry a VEX justification: they say the product is not affected.</summary>
    public static IReadOnlySet<string> JustificationStates { get; } =
        new HashSet<string>(StringComparer.Ordinal) { FalsePositive, WontFix, AcceptedRisk };

    public static string Label(string state) => state switch
    {
        New => "New",
        Confirmed => "Confirmed",
        FalsePositive => "False positive",
        WontFix => "Won't fix",
        AcceptedRisk => "Accepted risk",
        Fixed => "Fixed",
        Reopened => "Reopened",
        _ => state,
    };

    /// <summary>Returns problems with the request, or an empty list if the server should accept it.</summary>
    /// <param name="findingKind">The finding's <c>kind</c> when known; a justification is allowed only on <c>dependency_vuln</c>.</param>
    public static IReadOnlyList<string> Validate(TriageRequest request, DateOnly today, string? findingKind = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        var errors = new List<string>();
        if (!Manual.Contains(request.State))
        {
            errors.Add($"State must be one of: {string.Join(", ", Manual)}.");
        }

        var needsReason = request.State is FalsePositive or WontFix or AcceptedRisk;
        if (needsReason && string.IsNullOrWhiteSpace(request.Reason))
        {
            errors.Add($"{Label(request.State)} needs a reason.");
        }

        if (request.State == AcceptedRisk)
        {
            if (request.Expires is null)
            {
                errors.Add("Accepted risk needs an expiry date.");
            }
            else if (request.Expires.Value <= today)
            {
                errors.Add("The expiry date must be in the future.");
            }
        }

        var justification = string.IsNullOrWhiteSpace(request.Justification) ? null : request.Justification.Trim();
        if (justification is not null)
        {
            if (findingKind is not null && findingKind != FindingKinds.DependencyVuln)
            {
                errors.Add("A VEX justification applies only to dependency findings.");
            }
            else if (!VexJustifications.All.Contains(justification))
            {
                errors.Add($"Justification must be one of: {string.Join(", ", VexJustifications.All)}.");
            }
            else if (!JustificationStates.Contains(request.State))
            {
                errors.Add("A VEX justification says why the product is not affected; use it with false positive, won't fix or accepted risk.");
            }
        }

        return errors;
    }

    /// <summary>Drops a justification that does not belong on this finding, so it is never posted for SAST or licence findings.</summary>
    public static TriageRequest ForFinding(TriageRequest request, string kind)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (kind == FindingKinds.DependencyVuln)
        {
            var justification = string.IsNullOrWhiteSpace(request.Justification) ? null : request.Justification.Trim();
            return request with { Justification = justification };
        }

        return request with { Justification = null };
    }
}

/// <summary>CycloneDX 1.6 <c>impactAnalysisJustification</c> values the server accepts on dependency findings.</summary>
public static class VexJustifications
{
    public static IReadOnlyList<string> All { get; } =
    [
        "code_not_present",
        "code_not_reachable",
        "requires_configuration",
        "requires_dependency",
        "requires_environment",
        "protected_by_compiler",
        "protected_at_runtime",
        "protected_at_perimeter",
        "protected_by_mitigating_control",
    ];
}

public static class FindingKinds
{
    public const string DependencyVuln = "dependency_vuln";
}

public sealed record TriageRequest(string State, string? Reason, DateOnly? Expires, string? Justification = null);

public sealed record TriageEvent(string? FromState, string ToState, string Actor, string? Reason, string At);
