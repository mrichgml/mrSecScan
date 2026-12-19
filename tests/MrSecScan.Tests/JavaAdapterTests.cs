using MrSecScan.Engines.Java;

namespace MrSecScan.Tests;

public class JavaAdapterTests
{
    [Fact]
    public void Discovers_maven_and_gradle_modules()
    {
        using var dir = new TempDirectory();
        dir.Write("a/pom.xml", "<project/>");
        dir.Write("b/build.gradle.kts", "");
        dir.Write("a/target/pom.xml", "<project/>");

        var modules = JavaProjects.Discover(dir.Path);

        Assert.Equal(2, modules.Count);
        Assert.Contains(modules, m => m.BuildTool == "maven" && m.ClassesDirectory.EndsWith(Path.Combine("a", "target", "classes"), StringComparison.Ordinal));
        Assert.Contains(modules, m => m.BuildTool == "gradle" && m.ClassesDirectory.EndsWith(Path.Combine("build", "classes", "java", "main"), StringComparison.Ordinal));
    }

    [Fact]
    public void Launcher_arguments_have_no_textui()
    {
        var module = new JavaModule("/m", "maven", "/m/target/classes", ["/does/not/exist"]);
        var args = SpotBugsAdapter.BuildArguments(officialScript: false, pluginJar: "/fsb.jar", "/o.sarif", "/cp.jar", module);

        Assert.DoesNotContain("-textui", args);
        Assert.DoesNotContain("-pluginList", args);
        Assert.Equal(["-effort:max", "-low", "-sarif=/o.sarif", "-auxclasspath", "/cp.jar", "/m/target/classes"], args);
    }

    [Fact]
    public void Official_script_gets_textui_and_plugin()
    {
        var module = new JavaModule("/m", "maven", "/m/target/classes", []);
        var args = SpotBugsAdapter.BuildArguments(officialScript: true, pluginJar: "/fsb.jar", "/o.sarif", null, module);

        Assert.Equal(["-textui", "-pluginList", "/fsb.jar", "-effort:max", "-low", "-sarif=/o.sarif", "/m/target/classes"], args);
    }

    [Fact]
    public void Pmd_uses_security_ruleset_and_sarif() =>
        Assert.Equal(
            ["check", "-d", "/r", "-R", "category/java/security.xml", "-f", "sarif", "--no-cache", "--no-progress", "-r", "/o.sarif"],
            PmdAdapter.BuildArguments("/r", "/o.sarif"));
}
