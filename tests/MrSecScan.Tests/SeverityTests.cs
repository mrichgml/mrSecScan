using MrSecScan.Core.Model;

namespace MrSecScan.Tests;

public class SeverityTests
{
    [Fact]
    public void High_impact_cwe_raises_to_high() =>
        Assert.Equal(Severity.High, CweSeverity.ApplyFloor(Severity.Low, ["CWE-78"]));

    [Fact]
    public void Floor_never_lowers() =>
        Assert.Equal(Severity.Critical, CweSeverity.ApplyFloor(Severity.Critical, ["CWE-78"]));

    [Fact]
    public void Other_cwe_unchanged() =>
        Assert.Equal(Severity.Low, CweSeverity.ApplyFloor(Severity.Low, ["CWE-398"]));

    [Theory]
    [InlineData(Severity.Critical, "error")]
    [InlineData(Severity.High, "error")]
    [InlineData(Severity.Medium, "warning")]
    [InlineData(Severity.Low, "note")]
    [InlineData(Severity.Info, "note")]
    public void Maps_to_sarif_level(Severity severity, string level) =>
        Assert.Equal(level, severity.ToSarifLevel());

    [Fact]
    public void Raise_caps_at_critical() =>
        Assert.Equal(Severity.Critical, Severity.Critical.Raise());

    [Theory]
    [InlineData("HIGH", true, Severity.High)]
    [InlineData("nope", false, Severity.Info)]
    [InlineData(null, false, Severity.Info)]
    public void TryParse_handles_input(string? input, bool ok, Severity expected)
    {
        Assert.Equal(ok, SeverityExtensions.TryParse(input, out var severity));
        Assert.Equal(expected, severity);
    }
}
