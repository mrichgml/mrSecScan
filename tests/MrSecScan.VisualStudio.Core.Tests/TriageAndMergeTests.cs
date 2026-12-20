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
    public void MergeTakesServerStateByFingerprint()
    {
        var local = new[] { Make("a"), Make("b"), Make("c"), Make("d") };
        var server = new[]
        {
            Make("a", TriageStates.Confirmed, "id-a") with { YouTrackIssueId = "SEC-9" },
            Make("b", TriageStates.Fixed, "id-b"),
            Make("c", TriageStates.New, "id-c", duplicateOf: "id-a"),
        };

        var merged = FindingMerger.Merge(local, server);

        Assert.Equal(["a", "b", "d"], merged.Select(f => f.Fingerprint));
        Assert.Equal(("id-a", TriageStates.Confirmed, "SEC-9"), (merged[0].Id, merged[0].State, merged[0].YouTrackIssueId));
        Assert.Equal(TriageStates.Reopened, merged[1].State);
        Assert.Null(merged[2].Id);
    }
}
