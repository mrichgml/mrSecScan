using MrSecScan.Server.Data;

namespace MrSecScan.Server.Vex;

/// <summary>
/// What a triage decision on a dependency vulnerability means as a VEX statement, in both CycloneDX and CSAF terms.
/// See docs/vex.md for the table.
/// </summary>
/// <param name="CdxState">CycloneDX analysis.state.</param>
/// <param name="CdxJustification">CycloneDX analysis.justification (only with not_affected).</param>
/// <param name="CdxResponse">CycloneDX analysis.response.</param>
/// <param name="CsafStatus">CSAF product_status group: known_affected, known_not_affected, fixed or under_investigation.</param>
/// <param name="CsafFlag">CSAF flag label for known_not_affected, when a justification is known.</param>
/// <param name="CsafRemediation">CSAF remediation category for known_affected (the VEX "action statement").</param>
/// <param name="Detail">Human-readable explanation: the triage reason, expiry, or upgrade advice.</param>
public sealed record VexDecision(
    string CdxState,
    string? CdxJustification,
    IReadOnlyList<string> CdxResponse,
    string CsafStatus,
    string? CsafFlag,
    string? CsafRemediation,
    string Detail)
{
    public const string KnownAffected = "known_affected";
    public const string KnownNotAffected = "known_not_affected";
    public const string Fixed = "fixed";
    public const string UnderInvestigation = "under_investigation";

    public static VexDecision For(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        var reason = string.IsNullOrWhiteSpace(finding.StateReason) ? null : finding.StateReason.Trim();
        var upgrade = finding.FixedVersions.Count > 0 ? $"Upgrade to {string.Join(" or ", finding.FixedVersions)}." : null;
        var justification = finding.VexJustification;

        VexDecision NotAffected(string why) =>
            new("not_affected", justification, [], KnownNotAffected, CsafFlagFor(justification), null, why);

        return finding.State switch
        {
            FindingStates.Fixed => new("resolved", null, [], Fixed, null, null,
                "No longer reported on the default branch: the dependency was upgraded or removed."),
            FindingStates.Confirmed => new("exploitable", null, upgrade is null ? ["can_not_fix"] : ["update"], KnownAffected, null,
                upgrade is null ? "none_available" : "vendor_fix", Join("Confirmed as affecting the product.", reason, upgrade ?? "No fixed version is published yet.")),
            FindingStates.FalsePositive when justification is not null => NotAffected(Join("Not affected.", reason)),
            FindingStates.FalsePositive => new("false_positive", null, [], KnownNotAffected, null, null, Join("Not affected (false positive).", reason)),
            FindingStates.WontFix when justification is not null => NotAffected(Join("Not affected; no fix planned.", reason)),
            FindingStates.WontFix => new("exploitable", null, ["will_not_fix"], KnownAffected, null, "no_fix_planned", Join("Affected; no fix planned.", reason)),
            FindingStates.AcceptedRisk when justification is not null => NotAffected(Join("Not affected.", reason, Expiry(finding))),
            FindingStates.AcceptedRisk => new("exploitable", null, ["will_not_fix"], KnownAffected, null, "no_fix_planned",
                Join("Affected; risk accepted.", reason, Expiry(finding), upgrade)),
            _ => new("in_triage", null, [], UnderInvestigation, null, null, "Under investigation."),
        };
    }

    /// <summary>Maps a CycloneDX justification to the closest CSAF 2.0 flag label.</summary>
    public static string? CsafFlagFor(string? justification) => justification switch
    {
        "code_not_present" => "vulnerable_code_not_present",
        "code_not_reachable" or "requires_configuration" or "requires_dependency" or "requires_environment" => "vulnerable_code_not_in_execute_path",
        "protected_by_compiler" or "protected_at_runtime" => "inline_mitigations_already_exist",
        "protected_at_perimeter" or "protected_by_mitigating_control" => "vulnerable_code_cannot_be_controlled_by_adversary",
        _ => null,
    };

    private static string? Expiry(Finding f) => f.AcceptedRiskExpires is { } d ? $"Decision to be reviewed by {d:yyyy-MM-dd}." : null;

    private static string Join(params string?[] parts) => string.Join(" ", parts.Where(p => !string.IsNullOrWhiteSpace(p)));
}
