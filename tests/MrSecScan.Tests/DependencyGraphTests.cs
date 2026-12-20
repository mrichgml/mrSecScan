using System.Text.Json;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;
using MrSecScan.Core.Sbom;

namespace MrSecScan.Tests;

public class DependencyGraphTests
{
    private static string Fixture(params string[] parts) => Path.Combine([Repo.Root, "fixtures", "sbom-graph", .. parts]);

    [Fact]
    public void NuGet_lock_records_direct_and_transitive_edges()
    {
        var edges = DependencyGraphCollector.ParseNuGetLock(File.ReadAllText(Fixture("nuget", "packages.lock.json")));

        Assert.Contains(edges, e => e.FromPurl is null && e.ToPurl == "pkg:nuget/JsonSchema.Net@8.0.5");
        Assert.Contains(edges, e => e.FromPurl is null && e.ToPurl == "pkg:nuget/Newtonsoft.Json@12.0.1");
        Assert.Contains(edges, e => e.FromPurl == "pkg:nuget/JsonSchema.Net@8.0.5" && e.ToPurl == "pkg:nuget/JsonPointer.Net@6.0.1");
        Assert.Contains(edges, e => e.FromPurl == "pkg:nuget/JsonPointer.Net@6.0.1" && e.ToPurl == "pkg:nuget/Humanizer.Core@3.0.1");
        Assert.DoesNotContain(edges, e => e.FromPurl is null && e.ToPurl.Contains("JsonPointer.Net", StringComparison.Ordinal));
    }

    [Fact]
    public void Cargo_lock_records_crate_edges()
    {
        var edges = DependencyGraphCollector.ParseCargoLock(File.ReadAllText(Fixture("cargo", "Cargo.lock")));

        Assert.Contains(edges, e => e.FromPurl is null && e.ToPurl == "pkg:cargo/time@0.1.44");
        Assert.Contains(edges, e => e.FromPurl == "pkg:cargo/time@0.1.44" && e.ToPurl == "pkg:cargo/libc@0.2.192");
        Assert.Contains(edges, e => e.FromPurl == "pkg:cargo/winapi@0.3.9" && e.ToPurl == "pkg:cargo/winapi-x86_64-pc-windows-gnu@0.4.0");
    }

    [Fact]
    public void Maven_tree_records_transitive_edges()
    {
        var edges = DependencyGraphCollector.ParseMavenTree(File.ReadAllText(Fixture("maven", "dependency-tree.txt")));

        Assert.Contains(edges, e => e.FromPurl is null && e.ToPurl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
        Assert.Contains(edges, e => e.FromPurl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
            && e.ToPurl == "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1");
    }

    [Fact]
    public void Maven_tree_accepts_info_prefixes_and_sibling_markers()
    {
        const string tree = """
            [INFO] com.example:app:jar:1.0
            [INFO] +- g:one:jar:1.0:compile
            [INFO] |  \- g:child:jar:2.0:compile
            [INFO] \- g:two:jar:3.0:compile
            """;

        var edges = DependencyGraphCollector.ParseMavenTree(tree);

        Assert.Contains(edges, e => e.FromPurl is null && e.ToPurl == "pkg:maven/g/one@1.0");
        Assert.Contains(edges, e => e.FromPurl == "pkg:maven/g/one@1.0" && e.ToPurl == "pkg:maven/g/child@2.0");
        Assert.Contains(edges, e => e.FromPurl is null && e.ToPurl == "pkg:maven/g/two@3.0");
    }

    [Fact]
    public void Gradle_tree_records_transitive_edges()
    {
        var edges = DependencyGraphCollector.ParseGradleTree(File.ReadAllText(Fixture("gradle", "dependencies.txt")));

        Assert.Contains(edges, e => e.FromPurl is null && e.ToPurl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
        Assert.Contains(edges, e => e.FromPurl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
            && e.ToPurl == "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1");
    }

    [Fact]
    public void Gradle_tree_accepts_branch_markers_and_resolved_versions()
    {
        const string tree = """
            runtimeClasspath - Runtime classpath of source set 'main'.
            +--- g:one:1.0
            |    \--- g:child:2.0 -> 2.1
            \--- g:two:3.0
            """;

        var edges = DependencyGraphCollector.ParseGradleTree(tree);

        Assert.Contains(edges, e => e.FromPurl is null && e.ToPurl == "pkg:maven/g/one@1.0");
        Assert.Contains(edges, e => e.FromPurl == "pkg:maven/g/one@1.0" && e.ToPurl == "pkg:maven/g/child@2.1");
        Assert.Contains(edges, e => e.FromPurl is null && e.ToPurl == "pkg:maven/g/two@3.0");
    }

    [Fact]
    public void Writers_emit_the_graph_and_the_minimum_elements_check_passes()
    {
        var components = new[]
        {
            Component("pkg:nuget/JsonSchema.Net@8.0.5", "JsonSchema.Net", "8.0.5"),
            Component("pkg:nuget/JsonPointer.Net@6.0.1", "JsonPointer.Net", "6.0.1"),
        };
        var edges = DependencyGraphCollector.ParseNuGetLock(File.ReadAllText(Fixture("nuget", "packages.lock.json")));
        var graph = new DependencyGraph(true, ["nuget/packages.lock.json"], edges, []);
        var now = DateTimeOffset.UtcNow;
        var result = new ScanResult("/repo", now, now, [new EngineRun("osv-scanner", "2.8.0", [], [], TimeSpan.Zero, components)], [])
        {
            Graph = graph,
        };

        using var bom = JsonDocument.Parse(CycloneDxWriter.Write(result, "0.1.0", "graph", Guid.Empty));
        var dependencies = bom.RootElement.GetProperty("dependencies").EnumerateArray().ToList();
        var schema = dependencies.Single(d => d.GetProperty("ref").GetString() == "pkg:nuget/JsonSchema.Net@8.0.5");
        Assert.Contains(schema.GetProperty("dependsOn").EnumerateArray(), d => d.GetString() == "pkg:nuget/JsonPointer.Net@6.0.1");
        var root = dependencies.Single(d => d.GetProperty("ref").GetString() == "root-component");
        Assert.Contains(root.GetProperty("dependsOn").EnumerateArray(), d => d.GetString() == "pkg:nuget/JsonSchema.Net@8.0.5");
        Assert.Equal("present", bom.RootElement.GetProperty("metadata").GetProperty("properties")[0].GetProperty("value").GetString());

        var spdx = SpdxWriter.Write(result, "0.1.0", "graph", Guid.Empty);
        using var spdxDoc = JsonDocument.Parse(spdx);
        Assert.Contains(
            spdxDoc.RootElement.GetProperty("relationships").EnumerateArray(),
            r => r.GetProperty("relationshipType").GetString() == "DEPENDS_ON");
        OfficialSchemas.AssertValid(OfficialSchemas.CycloneDx, CycloneDxWriter.Write(result, "0.1.0", "graph", Guid.Empty));
        OfficialSchemas.AssertValid(OfficialSchemas.Spdx, spdx);

        var roundTrip = SbomFormats.ForStorage(spdx);
        using var stored = JsonDocument.Parse(roundTrip);
        Assert.True(stored.RootElement.TryGetProperty("dependencies", out var storedDeps));
        Assert.Contains(
            storedDeps.EnumerateArray().SelectMany(d => d.GetProperty("dependsOn").EnumerateArray()),
            d => d.GetString() == "pkg:nuget/JsonPointer.Net@6.0.1");

        var checks = SbomMinimumElements.Check(components, dependencyGraphPresent: true);
        Assert.True(checks.Single(c => c.Element == "Dependency relationship").Passed);
        Assert.False(SbomMinimumElements.Check(components).Single(c => c.Element == "Dependency relationship").Passed);
    }

    [Fact]
    public async Task Collector_reads_the_nuget_and_cargo_fixtures_without_build_tools()
    {
        using var dir = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(dir.Path, "nuget"));
        Directory.CreateDirectory(Path.Combine(dir.Path, "cargo"));
        File.Copy(Fixture("nuget", "packages.lock.json"), Path.Combine(dir.Path, "nuget", "packages.lock.json"));
        File.Copy(Fixture("cargo", "Cargo.lock"), Path.Combine(dir.Path, "cargo", "Cargo.lock"));

        var graph = await new DependencyGraphCollector(new ProcessRunner()).CollectAsync(dir.Path, TestContext.Current.CancellationToken);

        Assert.True(graph.IsPresent);
        Assert.Contains(graph.Sources, s => s.Replace('\\', '/') == "nuget/packages.lock.json");
        Assert.Contains(graph.Sources, s => s.Replace('\\', '/') == "cargo/Cargo.lock");
        Assert.Contains(graph.Edges, e => e.FromPurl == "pkg:nuget/JsonSchema.Net@8.0.5" && e.ToPurl == "pkg:nuget/JsonPointer.Net@6.0.1");
        Assert.Contains(graph.Edges, e => e.FromPurl is null && e.ToPurl == "pkg:cargo/time@0.1.44");
    }

    [RequiresToolFact(["mvn"])]
    public async Task Collector_runs_maven_dependency_tree()
    {
        var graph = await new DependencyGraphCollector(new ProcessRunner())
            .CollectAsync(Fixture("maven"), TestContext.Current.CancellationToken);

        Assert.True(graph.IsPresent, string.Join('\n', graph.Warnings));
        Assert.Contains(graph.Edges, e => e.FromPurl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
            && e.ToPurl == "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1");
    }

    [Fact]
    public async Task Collector_runs_gradle_dependencies_when_gradle_is_installed()
    {
        var runner = new ProcessRunner();
        if (runner.FindExecutable("gradle") is null)
        {
            Assert.Skip("gradle is not installed.");
        }

        var graph = await new DependencyGraphCollector(runner)
            .CollectAsync(Fixture("gradle"), TestContext.Current.CancellationToken);

        Assert.True(graph.IsPresent, string.Join('\n', graph.Warnings));
        Assert.Contains(graph.Edges, e => e.FromPurl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
            && e.ToPurl == "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1");
    }

    private static Component Component(string purl, string name, string version) =>
        new(purl, "NuGet", null, name, version, "packages.lock.json", [], []);
}
