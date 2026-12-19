using System.Diagnostics;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;
using MrSecScan.Core.Sarif;

namespace MrSecScan.Engines.Java;

/// <summary>
/// PMD (BSD-style licence) source analysis with the Java security ruleset. Works on source, so no build is needed.
/// Prefers the <c>mrsecscan-pmd</c> launcher; falls back to an official <c>pmd</c> install.
/// </summary>
public sealed class PmdAdapter(IProcessRunner runner) : IEngineAdapter
{
    internal const string Launcher = "mrsecscan-pmd";
    internal const string Rulesets = "category/java/security.xml";

    private static readonly Dictionary<string, string> FallbackCwes = new(StringComparer.Ordinal)
    {
        ["HardCodedCryptoKey"] = "CWE-321",
        ["InsecureCryptoIv"] = "CWE-329",
    };

    public string Name => "pmd";

    public IReadOnlyCollection<string> Languages { get; } = ["java"];

    public bool IsAvailable() => runner.FindExecutable(Launcher) is not null || runner.FindExecutable("pmd") is not null;

    public async Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        var executable = runner.FindExecutable(Launcher) ?? runner.FindExecutable("pmd") ?? "pmd";
        if (SourceFiles.Find(context.Root, [".java"]).Count == 0)
        {
            return new EngineRun(Name, null, [], ["No Java source files found."], stopwatch.Elapsed);
        }

        var sarifFile = Path.Combine(Path.GetTempPath(), "mrsecscan-pmd-" + Guid.NewGuid().ToString("N") + ".sarif");
        try
        {
            var result = await runner.RunAsync(executable, BuildArguments(context.Root, sarifFile), context.Root, cancellationToken).ConfigureAwait(false);
            var warnings = new List<string>();

            // PMD exits 4 when violations are found; anything else non-zero is a failure.
            if (result.ExitCode is not (0 or 4))
            {
                warnings.Add($"pmd exited with code {result.ExitCode}.");
            }

            if (!File.Exists(sarifFile))
            {
                warnings.Add("pmd produced no report.");
                return new EngineRun(Name, null, [], warnings, stopwatch.Elapsed);
            }

            var imported = Import(await File.ReadAllTextAsync(sarifFile, cancellationToken).ConfigureAwait(false), context);
            return new EngineRun(Name, imported.ToolVersion, imported.Findings, warnings, stopwatch.Elapsed);
        }
        finally
        {
            File.Delete(sarifFile);
        }
    }

    internal static IReadOnlyList<string> BuildArguments(string root, string sarifFile) =>
        ["check", "-d", root, "-R", Rulesets, "-f", "sarif", "--no-cache", "--no-progress", "-r", sarifFile];

    public static SarifImportResult Import(string sarif, ScanContext context) =>
        SarifImporter.Import(sarif, context, new SarifImportOptions("pmd", rule => rule.HasTag("Security"), FallbackCwes));
}
