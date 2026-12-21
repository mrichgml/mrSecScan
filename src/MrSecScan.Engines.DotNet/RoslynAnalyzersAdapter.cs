using System.Diagnostics;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;
using MrSecScan.Core.Sarif;

namespace MrSecScan.Engines.DotNet;

/// <summary>
/// Builds C# projects with the .NET SDK's built-in security analyzers (Microsoft.CodeAnalysis.NetAnalyzers, MIT)
/// switched fully on, including the CA3xxx taint-analysis rules, and reads the compiler's SARIF error logs.
/// Note: this runs a real build of the scanned code, so MSBuild logic in that code executes. Only scan trusted repositories,
/// or run inside a disposable container.
/// </summary>
public sealed class RoslynAnalyzersAdapter(IProcessRunner runner) : IEngineAdapter
{
    internal const string TargetsFileContent = """
        <Project>
          <!-- Injected by mrSecScan: write one SARIF 2.1 error log per project and target framework. -->
          <PropertyGroup Condition="'$(MrSecScanErrorLogDir)' != ''">
            <ErrorLog>$(MrSecScanErrorLogDir)/$(MSBuildProjectName)-$(TargetFramework)-$([System.Guid]::NewGuid().ToString('N')).sarif,version=2.1</ErrorLog>
          </PropertyGroup>
        </Project>
        """;

    public string Name => "roslyn";

    public IReadOnlyCollection<string> Languages { get; } = ["csharp"];

    // The .NET runtime image ships the `dotnet` host and no SDK. Roslyn needs the SDK to build.
    public bool IsAvailable()
    {
        var dotnet = runner.FindExecutable("dotnet");
        return dotnet is not null && HasSdk(dotnet);
    }

    /// <summary>True when <paramref name="dotnetPath"/> belongs to an SDK install, not a runtime-only install.</summary>
    internal static bool HasSdk(string dotnetPath)
    {
        try
        {
            var root = Environment.GetEnvironmentVariable("DOTNET_ROOT");
            if (string.IsNullOrWhiteSpace(root))
            {
                var resolved = File.ResolveLinkTarget(dotnetPath, returnFinalTarget: true)?.FullName ?? dotnetPath;
                root = Path.GetDirectoryName(resolved);
            }

            if (string.IsNullOrWhiteSpace(root))
            {
                return false;
            }

            var sdk = Path.Combine(root, "sdk");
            return Directory.Exists(sdk) && Directory.EnumerateFileSystemEntries(sdk).Any();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public async Task<EngineRun> RunAsync(ScanContext context, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        var dotnet = runner.FindExecutable("dotnet") ?? "dotnet";
        var version = (await runner.RunAsync(dotnet, ["--version"], context.Root, cancellationToken).ConfigureAwait(false)).StandardOutput.Trim();
        var warnings = new List<string>();
        var findings = new List<RawFinding>();

        var targets = FindBuildTargets(context.Root);
        if (targets.Count == 0)
        {
            return new EngineRun(Name, version, [], ["No C# solution or project found."], stopwatch.Elapsed);
        }

        var workDirectory = Directory.CreateTempSubdirectory("mrsecscan-roslyn-");
        try
        {
            var targetsFile = Path.Combine(workDirectory.FullName, "mrsecscan.targets");
            await File.WriteAllTextAsync(targetsFile, TargetsFileContent, cancellationToken).ConfigureAwait(false);
            var logDirectory = workDirectory.CreateSubdirectory("logs").FullName;

            foreach (var target in targets)
            {
                var result = await runner.RunAsync(dotnet, BuildArguments(target, targetsFile, logDirectory), context.Root, cancellationToken).ConfigureAwait(false);
                if (result.ExitCode != 0)
                {
                    warnings.Add($"dotnet build of {context.Relativise(target)} failed (exit {result.ExitCode}); results may be incomplete.");
                }
            }

            foreach (var log in Directory.EnumerateFiles(logDirectory, "*.sarif").Order(StringComparer.Ordinal))
            {
                findings.AddRange(Parse(await File.ReadAllTextAsync(log, cancellationToken).ConfigureAwait(false), context));
            }
        }
        finally
        {
            workDirectory.Delete(recursive: true);
        }

        return new EngineRun(Name, version, Deduplicate(findings), warnings, stopwatch.Elapsed);
    }

    internal static IReadOnlyList<string> BuildArguments(string target, string targetsFile, string logDirectory) =>
    [
        "build",
        target,
        "--no-incremental",
        "-nologo",
        "-v:q",
        "-p:AnalysisModeSecurity=All",
        "-p:RunAnalyzersDuringBuild=true",
        "-p:TreatWarningsAsErrors=false",
        "-p:CodeAnalysisTreatWarningsAsErrors=false",
        "-p:EnforceCodeStyleInBuild=false",
        "-p:CustomAfterMicrosoftCommonTargets=" + targetsFile,
        "-p:MrSecScanErrorLogDir=" + logDirectory,
    ];

    /// <summary>Prefers a solution at the root; otherwise every C# project, skipping build and VCS folders.</summary>
    internal static IReadOnlyList<string> FindBuildTargets(string root)
    {
        var solutions = Directory.EnumerateFiles(root, "*.slnx").Concat(Directory.EnumerateFiles(root, "*.sln"))
            .Order(StringComparer.Ordinal).ToList();
        if (solutions.Count > 0)
        {
            return [solutions[0]];
        }

        return SourceFiles.Find(root, [".csproj"]);
    }

    /// <summary>Reads a Roslyn SARIF 2.1 error log, keeping security-category diagnostics and known CA security rules.</summary>
    public static IReadOnlyList<RawFinding> Parse(string sarif, ScanContext context) =>
        SarifImporter.Import(sarif, context, ImportOptions).Findings;

    internal static SarifImportOptions ImportOptions { get; } = new(
        "roslyn",
        rule => rule.HasTag("Security") || RoslynCwes.IsKnown(rule.Id),
        FallbackCweList: RoslynCwes.For);

    /// <summary>Multi-targeted projects report the same diagnostic once per target framework.</summary>
    internal static IReadOnlyList<RawFinding> Deduplicate(IEnumerable<RawFinding> findings) =>
        findings.DistinctBy(f => (f.RuleId, f.Location.Path, f.Location.StartLine, f.Location.StartColumn)).ToList();
}
