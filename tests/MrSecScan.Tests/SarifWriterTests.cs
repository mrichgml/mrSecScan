using System.Text.Json;
using MrSecScan.Core.Model;
using MrSecScan.Core.Sarif;

namespace MrSecScan.Tests;

public class SarifWriterTests
{
    private static ScanResult Sample()
    {
        var raw = new RawFinding("cppcheck", "nullPointer", "Null pointer", Severity.High,
            new SourceLocation("src/a.cpp", 20, 17, "ns::f"), ["CWE-476"]);
        var now = DateTimeOffset.UtcNow;
        return new ScanResult(
            "/repo",
            now,
            now,
            [new EngineRun("cppcheck", "2.13.0", [raw], ["something odd"], TimeSpan.Zero), new EngineRun("clang-tidy", null, [], [], TimeSpan.Zero)],
            [new Finding(raw, new string('a', 64), new string('b', 64))]);
    }

    [Fact]
    public void Writes_valid_sarif_2_1_0_structure()
    {
        using var doc = JsonDocument.Parse(SarifWriter.Write(Sample()));
        var root = doc.RootElement;

        Assert.Equal("2.1.0", root.GetProperty("version").GetString());
        var runs = root.GetProperty("runs");
        Assert.Equal(2, runs.GetArrayLength());

        var run = runs[0];
        Assert.Equal("cppcheck", run.GetProperty("tool").GetProperty("driver").GetProperty("name").GetString());
        Assert.Equal("2.13.0", run.GetProperty("tool").GetProperty("driver").GetProperty("version").GetString());
        Assert.Equal("nullPointer", run.GetProperty("tool").GetProperty("driver").GetProperty("rules")[0].GetProperty("id").GetString());

        var result = run.GetProperty("results")[0];
        Assert.Equal("error", result.GetProperty("level").GetString());
        Assert.Equal(new string('a', 64), result.GetProperty("partialFingerprints").GetProperty(SarifWriter.FingerprintKey).GetString());
        var physical = result.GetProperty("locations")[0].GetProperty("physicalLocation");
        Assert.Equal("src/a.cpp", physical.GetProperty("artifactLocation").GetProperty("uri").GetString());
        Assert.Equal("SRCROOT", physical.GetProperty("artifactLocation").GetProperty("uriBaseId").GetString());
        Assert.Equal(20, physical.GetProperty("region").GetProperty("startLine").GetInt32());
        Assert.Equal("ns::f", result.GetProperty("locations")[0].GetProperty("logicalLocations")[0].GetProperty("fullyQualifiedName").GetString());
        Assert.Equal("CWE-476", result.GetProperty("properties").GetProperty("cwe")[0].GetString());
    }

    [Fact]
    public void Engine_warnings_become_notifications()
    {
        using var doc = JsonDocument.Parse(SarifWriter.Write(Sample()));
        var notification = doc.RootElement.GetProperty("runs")[0].GetProperty("invocations")[0]
            .GetProperty("toolExecutionNotifications")[0];
        Assert.Equal("something odd", notification.GetProperty("message").GetProperty("text").GetString());
    }

    [Fact]
    public void Run_without_version_omits_it()
    {
        using var doc = JsonDocument.Parse(SarifWriter.Write(Sample()));
        Assert.False(doc.RootElement.GetProperty("runs")[1].GetProperty("tool").GetProperty("driver").TryGetProperty("version", out _));
    }
}
