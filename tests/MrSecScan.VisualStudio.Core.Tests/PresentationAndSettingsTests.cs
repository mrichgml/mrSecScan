using MrSecScan.VisualStudio.Core;

namespace MrSecScan.VisualStudio.Core.Tests;

public sealed class PresentationAndSettingsTests : IDisposable
{
    private readonly string root = Path.Combine(Path.GetTempPath(), "mrsecscan-vs-" + Guid.NewGuid().ToString("N"));

    public PresentationAndSettingsTests() => Directory.CreateDirectory(this.root);

    public void Dispose() => Directory.Delete(this.root, recursive: true);

    private static Finding Sample(string kind = "sast") => new()
    {
        Fingerprint = "f",
        Engine = "opengrep",
        RuleId = "csharp.sqli",
        Title = "SQL query built from user input",
        Severity = Severity.High,
        Kind = kind,
        Path = "src/Db.cs",
        Line = 42,
        Cwes = ["CWE-89"],
    };

    [Theory]
    [InlineData(Severity.Critical, ErrorListLevel.Error)]
    [InlineData(Severity.High, ErrorListLevel.Error)]
    [InlineData(Severity.Medium, ErrorListLevel.Warning)]
    [InlineData(Severity.Low, ErrorListLevel.Message)]
    [InlineData(Severity.Info, ErrorListLevel.Message)]
    public void MapsSeverityToErrorListLevel(Severity severity, ErrorListLevel level) =>
        Assert.Equal(level, FindingPresentation.Level(severity));

    [Fact]
    public void FormatsErrorListEntries()
    {
        var finding = Sample();

        Assert.Equal("[high] SQL query built from user input (CWE-89)", FindingPresentation.ErrorListText(finding));
        Assert.Equal("[high] SQL query built from user input (CWE-89) - Confirmed", FindingPresentation.ErrorListText(finding with { State = TriageStates.Confirmed }));
        Assert.Equal("opengrep:csharp.sqli", FindingPresentation.Code(finding));
        Assert.Equal("src/Db.cs:42", FindingPresentation.Location(finding));
    }

    [Fact]
    public void EditorShowsOnlyOpenPrimaryFindingsWithAPath()
    {
        var findings = new[]
        {
            Sample(),
            Sample() with { State = TriageStates.FalsePositive },
            Sample() with { DuplicateOfId = "x" },
            Sample() with { Path = "" },
        };

        Assert.Single(FindingPresentation.ForEditor(findings));
    }

    [Fact]
    public void GuidanceLinksToOpenReferences()
    {
        Assert.Equal(new Uri("https://cwe.mitre.org/data/definitions/89.html"), FixGuidance.CweUrl("CWE-89"));
        Assert.Null(FixGuidance.CweUrl("none"));
        Assert.Contains("See CWE-89", FixGuidance.Summary(Sample()), StringComparison.Ordinal);

        var dependency = Sample("dependency_vuln") with { RuleId = "GHSA-abcd-1234", Purl = "pkg:nuget/Foo@1.0.0", FixedVersions = ["1.0.1"] };
        Assert.Equal(new Uri("https://osv.dev/vulnerability/GHSA-abcd-1234"), FixGuidance.AdvisoryUrl(dependency));
        Assert.Equal("Vulnerable dependency pkg:nuget/Foo@1.0.0. Upgrade to 1.0.1.", FixGuidance.Summary(dependency));
        Assert.Null(FixGuidance.AdvisoryUrl(dependency with { RuleId = "../evil" }));
        Assert.Contains("licence policy", FixGuidance.Summary(Sample("licence")), StringComparison.Ordinal);
    }

    [Fact]
    public void BuildsTheScanCommandWithoutAShell()
    {
        Assert.Equal(["scan", "C:/repo", "--output", "out.sarif", "--no-teamcity"], ScanCommand.Arguments("C:/repo", "out.sarif"));
        Assert.Equal(["scan", "r", "--output", "o", "--no-teamcity", "--engines", "roslyn,opengrep"], ScanCommand.Arguments("r", "o", ["roslyn", "opengrep"]));
        Assert.True(ScanCommand.Succeeded(1));
        Assert.False(ScanCommand.Succeeded(2));
    }

    [Fact]
    public void ResolvesFilesOnlyInsideTheRepository()
    {
        Assert.Equal(Path.Combine(this.root, "src", "Db.cs"), FileLocator.Resolve(this.root, "src/Db.cs"));
        Assert.Null(FileLocator.Resolve(this.root, "../outside.cs"));
        Assert.Null(FileLocator.Resolve(this.root, "src/../../outside.cs"));
        Assert.Null(FileLocator.Resolve(this.root, Path.Combine(this.root, "abs.cs")));
        Assert.Null(FileLocator.Resolve(this.root, "C:/Windows/win.ini"));
        Assert.Null(FileLocator.Resolve(this.root, ""));
    }

    [Fact]
    public void LoadsSettingsFromTheRepository()
    {
        Directory.CreateDirectory(Path.Combine(this.root, ".git"));
        Directory.CreateDirectory(Path.Combine(this.root, ".mrsecscan"));
        var solutionDir = Directory.CreateDirectory(Path.Combine(this.root, "src", "App")).FullName;
        File.WriteAllText(Path.Combine(this.root, ExtensionSettings.RelativePath), """
            {
              // shared with the team
              "serverUrl": "https://mrsecscan.example.com",
              "projectId": "p1",
              "engines": ["roslyn", " opengrep ", ""],
            }
            """);

        var settings = ExtensionSettings.Load(solutionDir, p4ConfigFileName: "");

        Assert.Equal("https://mrsecscan.example.com", settings.ServerUrl);
        Assert.Equal("p1", settings.ProjectId);
        Assert.Equal(["roslyn", "opengrep"], settings.Engines);
        Assert.Equal("mrsecscan", settings.Cli);
        Assert.Equal(Path.GetFullPath(this.root), settings.RepositoryRoot);
        Assert.True(settings.HasServer);
    }

    [Fact]
    public void WithoutSettingsUsesTheGitRoot()
    {
        Directory.CreateDirectory(Path.Combine(this.root, ".git"));
        var solutionDir = Directory.CreateDirectory(Path.Combine(this.root, "app")).FullName;

        var settings = ExtensionSettings.Load(solutionDir, p4ConfigFileName: "");

        Assert.Equal(Path.GetFullPath(this.root), settings.RepositoryRoot);
        Assert.False(settings.HasServer);
    }

    [Fact]
    public void ReportsInvalidSettings() =>
        Assert.Throws<InvalidDataException>(() => ExtensionSettings.Parse("{ not json"));
}

public class ApiKeyTargetTests
{
    [Fact]
    public void UsesTheServerOrigin()
    {
        Assert.Equal("mrSecScan:https://scan.example.com", ApiKeyTarget.For("https://Scan.Example.com/some/path/"));
        Assert.Equal("mrSecScan:http://localhost:5080", ApiKeyTarget.For("http://localhost:5080"));
        Assert.Throws<ArgumentException>(() => ApiKeyTarget.For("nope"));
    }
}
