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
    public static IReadOnlyList<string> Validate(TriageRequest request, DateOnly today)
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

        return errors;
    }
}

public sealed record TriageRequest(string State, string? Reason, DateOnly? Expires);

public sealed record TriageEvent(string? FromState, string ToState, string Actor, string? Reason, string At);
