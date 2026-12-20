using MrSecScan.VisualStudio.Core;

namespace MrSecScan.VisualStudio.Core.Tests;

public class TriageAndMergeTests
{
    private static readonly DateOnly Today = new(2026, 12, 20);

    private static Finding Make(string fingerprint, string state = TriageStates.New, string? id = null, string? duplicateOf = null) => new()
    {
        Id = id,
        Fingerprint = fingerprint,
        Engine = "e",
        RuleId = "r",
        Title = "t",
        Severity = Severity.High,
        State = state,
        Path = "a.cs",
        Line = 3,
        DuplicateOfId = duplicateOf,
    };

    [Fact]
    public void AcceptsValidRequests()
    {
        Assert.Empty(TriageStates.Validate(new(TriageStates.Confirmed, null, null), Today));
        Assert.Empty(TriageStates.Validate(new(TriageStates.AcceptedRisk, "WAF rule", Today.AddDays(1)), Today));
    }

    [Theory]
    [InlineData(TriageStates.Fixed, "x", null, "State must be one of")]
    [InlineData(TriageStates.FalsePositive, " ", null, "False positive needs a reason.")]
    [InlineData(TriageStates.WontFix, null, null, "Won't fix needs a reason.")]
    [InlineData(TriageStates.AcceptedRisk, "r", null, "Accepted risk needs an expiry date.")]
    [InlineData(TriageStates.AcceptedRisk, "r", 0, "The expiry date must be in the future.")]
    public void RejectsInvalidRequests(string state, string? reason, int? expiresInDays, string expected)
    {
        var expires = expiresInDays is { } days ? Today.AddDays(days) : (DateOnly?)null;

        var errors = TriageStates.Validate(new(state, reason, expires), Today);

        Assert.Contains(errors, e => e.StartsWith(expected, StringComparison.Ordinal));
    }

    [Fact]
    public void LabelsStates()
    {
        Assert.Equal("Accepted risk", TriageStates.Label(TriageStates.AcceptedRisk));
        Assert.Equal("custom", TriageStates.Label("custom"));
        Assert.True(Make("a", TriageStates.Reopened).IsOpen);
        Assert.False(Make("a", TriageStates.WontFix).IsOpen);
    }

    [Fact]
    public void AcceptsAnOptionalVexJustificationOnADependencyFinding()
    {
        Assert.Empty(TriageStates.Validate(
            new(TriageStates.FalsePositive, "zipObjectDeep is never called", null, "code_not_reachable"),
            Today,
            FindingKinds.DependencyVuln));
        Assert.Empty(TriageStates.Validate(
            new(TriageStates.AcceptedRisk, "Internal tool only", Today.AddDays(30), "protected_at_perimeter"),
            Today,
            FindingKinds.DependencyVuln));
        Assert.Empty(TriageStates.Validate(new(TriageStates.WontFix, "Legacy", null), Today, FindingKinds.DependencyVuln));
    }

    [Theory]
    [InlineData(TriageStates.FalsePositive, "because", FindingKinds.DependencyVuln, "Justification must be one of")]
    [InlineData(TriageStates.Confirmed, "code_not_present", FindingKinds.DependencyVuln, "not affected")]
    [InlineData(TriageStates.FalsePositive, "code_not_reachable", "sast", "only to dependency findings")]
    public void RejectsAJustificationTheServerWouldRefuse(string state, string justification, string kind, string expected)
    {
        var reason = state is TriageStates.FalsePositive or TriageStates.WontFix or TriageStates.AcceptedRisk ? "reason" : null;
        var errors = TriageStates.Validate(new(state, reason, null, justification), Today, kind);
        Assert.Contains(errors, e => e.Contains(expected, StringComparison.Ordinal));
    }

    [Fact]
    public void DropsAJustificationThatDoesNotBelongOnTheFinding()
    {
        var request = new TriageRequest(TriageStates.FalsePositive, "guarded", null, " code_not_reachable ");
        Assert.Equal("code_not_reachable", TriageStates.ForFinding(request, FindingKinds.DependencyVuln).Justification);
        Assert.Null(TriageStates.ForFinding(request, "sast").Justification);
        Assert.Null(TriageStates.ForFinding(request with { Justification = "  " }, FindingKinds.DependencyVuln).Justification);
    }

    [Fact]
    public void MergeTakesServerStateByFingerprint()
    {
        var local = new[] { Make("a"), Make("b"), Make("c"), Make("d") };
        var server = new[]
        {
            Make("a", TriageStates.Confirmed, "id-a") with { YouTrackIssueId = "SEC-9", Kind = FindingKinds.DependencyVuln, VexJustification = "code_not_reachable", IntroducedCommit = "1001", FixedCommit = "1003" },
            Make("b", TriageStates.Fixed, "id-b"),
            Make("c", TriageStates.New, "id-c", duplicateOf: "id-a"),
        };

        var merged = FindingMerger.Merge(local, server);

        Assert.Equal(["a", "b", "d"], merged.Select(f => f.Fingerprint));
        Assert.Equal(("id-a", TriageStates.Confirmed, "SEC-9", FindingKinds.DependencyVuln, "code_not_reachable", "1001", "1003"), (merged[0].Id, merged[0].State, merged[0].YouTrackIssueId, merged[0].Kind, merged[0].VexJustification, merged[0].IntroducedCommit, merged[0].FixedCommit));
        Assert.Equal(TriageStates.Reopened, merged[1].State);
        Assert.Null(merged[2].Id);
    }
}
