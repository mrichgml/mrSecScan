using MrSecScan.VisualStudio.Core;

namespace MrSecScan.VisualStudio.Core.Tests;

public class FindingFiltersTests
{
    private static Finding Make(
        string fingerprint,
        Severity severity = Severity.High,
        string engine = "roslyn",
        string state = TriageStates.New) => new()
    {
        Fingerprint = fingerprint,
        Engine = engine,
        RuleId = "r",
        Title = "t",
        Severity = severity,
        State = state,
        Path = "a.cs",
        Line = 1,
    };

    private static readonly Finding[] Findings =
    [
        Make("open-high", Severity.High, "roslyn"),
        Make("open-low", Severity.Low, "opengrep"),
        Make("triaged-high", Severity.High, "roslyn", TriageStates.FalsePositive),
        Make("fixed-medium", Severity.Medium, "cppcheck", TriageStates.Fixed),
    ];

    [Fact]
    public void HidesTriagedFindingsUnlessAsked()
    {
        Assert.Equal(["open-high", "open-low"], FindingFilters.Apply(Findings, showTriaged: false).Select(f => f.Fingerprint));
        Assert.Equal(4, FindingFilters.Apply(Findings, showTriaged: true).Count);
    }

    [Fact]
    public void FiltersBySeverityAndByEngine()
    {
        Assert.Equal(["open-high"], FindingFilters.Apply(Findings, showTriaged: false, severity: "high").Select(f => f.Fingerprint));
        Assert.Equal(["open-low"], FindingFilters.Apply(Findings, showTriaged: false, engine: "opengrep").Select(f => f.Fingerprint));
        Assert.Equal(
            ["open-high", "triaged-high"],
            FindingFilters.Apply(Findings, showTriaged: true, severity: "HIGH", engine: "roslyn").Select(f => f.Fingerprint));
    }

    [Fact]
    public void TreatsAllAsNoFilterAndListsEngines()
    {
        Assert.Equal(2, FindingFilters.Apply(Findings, showTriaged: false, severity: FindingFilters.All, engine: "all").Count);
        Assert.Equal(["cppcheck", "opengrep", "roslyn"], FindingFilters.Engines(Findings));
    }
}
