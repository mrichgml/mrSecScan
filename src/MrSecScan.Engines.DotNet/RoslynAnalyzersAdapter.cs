using System.Diagnostics;
using System.Text.Json;
using MrSecScan.Core.Engines;
using MrSecScan.Core.Model;
using MrSecScan.Core.Processes;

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

    public bool IsAvailable() => runner.FindExecutable("dotnet") is not null;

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

    /// <summary>Reads a Roslyn SARIF 2.1 error log, keeping only security-category diagnostics.</summary>
    public static IReadOnlyList<RawFinding> Parse(string sarif, ScanContext context)
    {
        using var document = JsonDocument.Parse(sarif);
        var findings = new List<RawFinding>();
        foreach (var run in document.RootElement.GetProperty("runs").EnumerateArray())
        {
            var securityRules = SecurityRules(run);
            if (!run.TryGetProperty("results", out var results))
            {
                continue;
            }

            foreach (var result in results.EnumerateArray())
            {
                var ruleId = result.GetProperty("ruleId").GetString() ?? string.Empty;
                if (!securityRules.Contains(ruleId) && !RoslynCwes.IsKnown(ruleId))
                {
                    continue;
                }

                if (IsSuppressed(result) || !TryGetLocation(result, context, out var location))
                {
                    continue;
                }

                var cwes = RoslynCwes.For(ruleId);
                var level = result.TryGetProperty("level", out var l) ? l.GetString() : "warning";
                var baseSeverity = level == "error" ? Severity.High : Severity.Medium;
                var message = result.TryGetProperty("message", out var m) && m.TryGetProperty("text", out var t) ? t.GetString() ?? string.Empty : string.Empty;
                findings.Add(new RawFinding("roslyn", ruleId, message, CweSeverity.ApplyFloor(baseSeverity, cwes), location, cwes));
            }
        }

        return findings;
    }

    private static HashSet<string> SecurityRules(JsonElement run)
    {
        var rules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (run.TryGetProperty("tool", out var tool) && tool.TryGetProperty("driver", out var driver) && driver.TryGetProperty("rules", out var ruleArray))
        {
            foreach (var rule in ruleArray.EnumerateArray())
            {
                if (rule.TryGetProperty("properties", out var props) && props.TryGetProperty("category", out var category)
                    && string.Equals(category.GetString(), "Security", StringComparison.OrdinalIgnoreCase))
                {
                    rules.Add(rule.GetProperty("id").GetString() ?? string.Empty);
                }
            }
        }

        return rules;
    }

    private static bool IsSuppressed(JsonElement result) =>
        result.TryGetProperty("suppressions", out var suppressions) && suppressions.GetArrayLength() > 0;

    private static bool TryGetLocation(JsonElement result, ScanContext context, out SourceLocation location)
    {
        location = null!;
        if (!result.TryGetProperty("locations", out var locations) || locations.GetArrayLength() == 0)
        {
            return false;
        }

        var physical = locations[0].GetProperty("physicalLocation");
        var uri = physical.GetProperty("artifactLocation").GetProperty("uri").GetString();
        if (uri is null)
        {
            return false;
        }

        var path = Uri.TryCreate(uri, UriKind.Absolute, out var parsed) && parsed.IsFile ? parsed.LocalPath : uri;
        var region = physical.TryGetProperty("region", out var r) ? r : default;
        var line = region.ValueKind == JsonValueKind.Object && region.TryGetProperty("startLine", out var sl) ? sl.GetInt32() : 1;
        int? column = region.ValueKind == JsonValueKind.Object && region.TryGetProperty("startColumn", out var sc) ? sc.GetInt32() : null;
        location = new SourceLocation(context.Relativise(path), line, column);
        return true;
    }

    /// <summary>Multi-targeted projects report the same diagnostic once per target framework.</summary>
    internal static IReadOnlyList<RawFinding> Deduplicate(IEnumerable<RawFinding> findings) =>
        findings.DistinctBy(f => (f.RuleId, f.Location.Path, f.Location.StartLine, f.Location.StartColumn)).ToList();
}
