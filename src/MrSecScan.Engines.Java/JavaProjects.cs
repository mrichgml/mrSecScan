using MrSecScan.Core.Engines;
using MrSecScan.Core.Processes;

namespace MrSecScan.Engines.Java;

/// <summary>A Maven or Gradle module with its compiled classes and sources.</summary>
internal sealed record JavaModule(string Directory, string BuildTool, string ClassesDirectory, IReadOnlyList<string> SourceDirectories);

/// <summary>Finds Java modules and, if needed, compiles them so SpotBugs has bytecode to analyse.</summary>
internal static class JavaProjects
{
    public static IReadOnlyList<JavaModule> Discover(string root)
    {
        var modules = new List<JavaModule>();
        foreach (var pom in SourceFiles.Find(root, [".xml"]).Where(f => Path.GetFileName(f) == "pom.xml"))
        {
            var dir = Path.GetDirectoryName(pom)!;
            modules.Add(new JavaModule(dir, "maven", Path.Combine(dir, "target", "classes"), [Path.Combine(dir, "src", "main", "java")]));
        }

        foreach (var gradle in SourceFiles.Find(root, [".gradle", ".kts"]).Where(f => Path.GetFileName(f) is "build.gradle" or "build.gradle.kts"))
        {
            var dir = Path.GetDirectoryName(gradle)!;
            modules.Add(new JavaModule(dir, "gradle", Path.Combine(dir, "build", "classes", "java", "main"), [Path.Combine(dir, "src", "main", "java")]));
        }

        return modules;
    }

    /// <summary>
    /// Compiles modules that have no classes yet. This runs the project's build, so only scan trusted code
    /// outside a sandbox (see ADR 0005 / STATUS.md).
    /// </summary>
    public static async Task<List<string>> EnsureCompiledAsync(IProcessRunner runner, IReadOnlyList<JavaModule> modules, CancellationToken cancellationToken)
    {
        var warnings = new List<string>();
        foreach (var module in modules.Where(m => !Directory.Exists(m.ClassesDirectory)))
        {
            var (tool, args) = module.BuildTool == "maven"
                ? ("mvn", new[] { "-B", "-q", "-DskipTests", "compile" })
                : (File.Exists(Path.Combine(module.Directory, "gradlew")) ? Path.Combine(module.Directory, "gradlew") : "gradle", ["-q", "classes"]);
            var executable = Path.IsPathRooted(tool) ? tool : runner.FindExecutable(tool);
            if (executable is null)
            {
                warnings.Add($"{module.Directory}: not compiled and {tool} is not installed; skipped.");
                continue;
            }

            var result = await runner.RunAsync(executable, args, module.Directory, cancellationToken).ConfigureAwait(false);
            if (result.ExitCode != 0)
            {
                warnings.Add($"{module.Directory}: {module.BuildTool} compile failed (exit {result.ExitCode}).");
            }
        }

        return warnings;
    }

    /// <summary>Returns the compile classpath for a Maven module so SpotBugs can resolve library types (e.g. servlet sources).</summary>
    public static async Task<string?> MavenClasspathAsync(IProcessRunner runner, JavaModule module, CancellationToken cancellationToken)
    {
        if (module.BuildTool != "maven" || runner.FindExecutable("mvn") is not { } mvn)
        {
            return null;
        }

        var output = Path.Combine(Path.GetTempPath(), "mrsecscan-cp-" + Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            var result = await runner.RunAsync(mvn, ["-B", "-q", "dependency:build-classpath", "-Dmdep.outputFile=" + output], module.Directory, cancellationToken).ConfigureAwait(false);
            return result.ExitCode == 0 && File.Exists(output) ? (await File.ReadAllTextAsync(output, cancellationToken).ConfigureAwait(false)).Trim() : null;
        }
        finally
        {
            File.Delete(output);
        }
    }
}
