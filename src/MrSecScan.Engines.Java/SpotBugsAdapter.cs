using System.Diagnostics;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;
using MrSecScan.Core.Sarif;

namespace MrSecScan.Engines.Java;

/// <summary>
/// SpotBugs with the Find Security Bugs plugin (LGPL-2.1 / LGPL-3.0), run as a separate process on compiled classes.
/// Prefers the <c>mrsecscan-spotbugs</c> launcher from tools/install-java-engines.sh; falls back to an official
/// <c>spotbugs</c> install, adding the plugin from MRSECSCAN_FINDSECBUGS_JAR if set.
/// </summary>
public sealed class SpotBugsAdapter(IProcessRunner runner) : IEngineAdapter
{
    internal const string Launcher = "mrsecscan-spotbugs";

    /// <summary>Find Security Bugs rules whose SARIF metadata lacks a CWE.</summary>
    private static readonly Dictionary<string, string> FallbackCwes = new(StringComparer.Ordinal)
    {
        ["XSS_REQUEST_PARAMETER_TO_SERVLET_WRITER"] = "CWE-79",
        ["XSS_REQUEST_PARAMETER_TO_JSP_WRITER"] = "CWE-79",
        ["XSS_REQUEST_PARAMETER_TO_SEND_ERROR"] = "CWE-79",
    };

    /// <summary>Markers of untrusted input, not vulnerabilities in themselves.</summary>
    private static readonly HashSet<string> Informational = new(StringComparer.Ordinal)
    {
        "SERVLET_PARAMETER", "SERVLET_HEADER", "SERVLET_HEADER_REFERER", "SERVLET_HEADER_USER_AGENT",
        "SERVLET_QUERY_STRING", "SERVLET_SESSION_ID", "COOKIE_USAGE", "INFORMATION_EXPOSURE_THROUGH_AN_ERROR_MESSAGE",
    };

    public string Name => "spotbugs";

    public IReadOnlyCollection<string> Languages { get; } = ["java"];

    public bool IsAvailable() => runner.FindExecutable(Launcher) is not null || runner.FindExecutable("spotbugs") is not null;

    public async Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        var launcher = runner.FindExecutable(Launcher);
        var executable = launcher ?? runner.FindExecutable("spotbugs") ?? "spotbugs";
        var modules = JavaProjects.Discover(context.Root);
        if (modules.Count == 0)
        {
            return new EngineRun(Name, null, [], ["No Maven or Gradle Java project found."], stopwatch.Elapsed);
        }

        var warnings = await JavaProjects.EnsureCompiledAsync(runner, modules, cancellationToken).ConfigureAwait(false);
        var findings = new List<RawFinding>();
        string? version = null;

        foreach (var module in modules.Where(m => Directory.Exists(m.ClassesDirectory)))
        {
            var sarifFile = Path.Combine(Path.GetTempPath(), "mrsecscan-spotbugs-" + Guid.NewGuid().ToString("N") + ".sarif");
            try
            {
                var classpath = await JavaProjects.MavenClasspathAsync(runner, module, cancellationToken).ConfigureAwait(false);
                var arguments = BuildArguments(launcher is null, Environment.GetEnvironmentVariable("MRSECSCAN_FINDSECBUGS_JAR"), sarifFile, classpath, module);
                var result = await runner.RunAsync(executable, arguments, context.Root, cancellationToken).ConfigureAwait(false);
                if (!File.Exists(sarifFile))
                {
                    warnings.Add($"spotbugs produced no report for {context.Relativise(module.Directory)} (exit {result.ExitCode}).");
                    continue;
                }

                var imported = Import(await File.ReadAllTextAsync(sarifFile, cancellationToken).ConfigureAwait(false), context);
                version ??= imported.ToolVersion;
                findings.AddRange(imported.Findings);
            }
            finally
            {
                File.Delete(sarifFile);
            }
        }

        return new EngineRun(Name, version, findings, warnings, stopwatch.Elapsed);
    }

    internal static IReadOnlyList<string> BuildArguments(bool officialScript, string? pluginJar, string sarifFile, string? classpath, JavaModule module)
    {
        var arguments = new List<string>();
        if (officialScript)
        {
            arguments.Add("-textui");
            if (!string.IsNullOrEmpty(pluginJar))
            {
                arguments.AddRange(["-pluginList", pluginJar]);
            }
        }

        arguments.AddRange(["-effort:max", "-low", "-sarif=" + sarifFile]);
        if (!string.IsNullOrEmpty(classpath))
        {
            arguments.AddRange(["-auxclasspath", classpath]);
        }

        var sources = module.SourceDirectories.Where(Directory.Exists).ToList();
        if (sources.Count > 0)
        {
            arguments.AddRange(["-sourcepath", string.Join(Path.PathSeparator, sources)]);
        }

        arguments.Add(module.ClassesDirectory);
        return arguments;
    }

    public static SarifImportResult Import(string sarif, ScanContext context) =>
        SarifImporter.Import(sarif, context, new SarifImportOptions(
            "spotbugs",
            rule => rule.HasTag("SECURITY") && !Informational.Contains(rule.Id),
            FallbackCwes));
}
