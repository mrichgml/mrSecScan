using MrSecScan.VisualStudio.Core;

namespace MrSecScan.VisualStudio.Core.Tests;

public sealed class WorkspaceRootTests : IDisposable
{
    private readonly string root = Path.Combine(Path.GetTempPath(), "mrsecscan-root-" + Guid.NewGuid().ToString("N"));

    public WorkspaceRootTests() => Directory.CreateDirectory(this.root);

    public void Dispose() => Directory.Delete(this.root, recursive: true);

    private string Nested() => Directory.CreateDirectory(Path.Combine(this.root, "src", "App")).FullName;

    [Fact]
    public void NearestMrSecScanFolderWins()
    {
        Directory.CreateDirectory(Path.Combine(this.root, ".mrsecscan"));
        Directory.CreateDirectory(Path.Combine(this.root, ".git"));
        File.WriteAllText(Path.Combine(this.root, ".p4config"), "P4CLIENT=demo");
        var nearer = Directory.CreateDirectory(Path.Combine(this.root, "src")).FullName;
        Directory.CreateDirectory(Path.Combine(nearer, ".mrsecscan"));
        var start = Nested();

        Assert.Equal(Path.GetFullPath(nearer), WorkspaceRoot.Find(start, ".p4config"));
    }

    [Fact]
    public void P4ConfigFileWinsOverGit()
    {
        Directory.CreateDirectory(Path.Combine(this.root, ".git"));
        var client = Directory.CreateDirectory(Path.Combine(this.root, "src")).FullName;
        File.WriteAllText(Path.Combine(client, ".p4config"), "P4CLIENT=demo");

        Assert.Equal(Path.GetFullPath(client), WorkspaceRoot.Find(Nested(), ".p4config"));
    }

    [Fact]
    public void GitFolderOrFileIsUsedWhenNoEarlierMarkerExists()
    {
        Directory.CreateDirectory(Path.Combine(this.root, ".git"));
        Assert.Equal(Path.GetFullPath(this.root), WorkspaceRoot.Find(Nested(), ""));

        Directory.Delete(Path.Combine(this.root, ".git"));
        File.WriteAllText(Path.Combine(this.root, ".git"), "gitdir: ../.git/worktrees/app");
        Assert.Equal(Path.GetFullPath(this.root), WorkspaceRoot.Find(Nested(), ""));
    }

    [Fact]
    public void SolutionFolderIsTheFallback()
    {
        var start = Nested();
        Assert.Equal(Path.GetFullPath(start), WorkspaceRoot.Find(start, ""));
    }

    [Fact]
    public void PathLikeP4ConfigValuesAreIgnored()
    {
        Directory.CreateDirectory(Path.Combine(this.root, ".git"));
        File.WriteAllText(Path.Combine(this.root, ".p4config"), "P4CLIENT=demo");

        Assert.Null(WorkspaceRoot.FileName("../.p4config"));
        Assert.Null(WorkspaceRoot.FileName("dir/.p4config"));
        Assert.Null(WorkspaceRoot.FileName("dir\\.p4config"));
        Assert.Equal(Path.GetFullPath(this.root), WorkspaceRoot.Find(Nested(), "../.p4config"));
    }

    [Fact]
    public void SettingsAreReadFromTheDiscoveredRoot()
    {
        Directory.CreateDirectory(Path.Combine(this.root, ".git"));
        File.WriteAllText(Path.Combine(this.root, ".p4config"), "P4CLIENT=demo");
        Directory.CreateDirectory(Path.Combine(this.root, ".mrsecscan"));
        File.WriteAllText(Path.Combine(this.root, ExtensionSettings.RelativePath), """{ "projectId": "p1" }""");

        var settings = ExtensionSettings.Load(Nested(), ".p4config");

        Assert.Equal(Path.GetFullPath(this.root), settings.RepositoryRoot);
        Assert.Equal("p1", settings.ProjectId);
    }
}
