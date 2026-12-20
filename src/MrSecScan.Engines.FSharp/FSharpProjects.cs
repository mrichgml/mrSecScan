using MrSecScan.Core.Engines;

namespace MrSecScan.Engines.FSharp;

/// <summary>An F# solution, project or loose source file that FSharpLint should analyse once.</summary>
/// <param name="Path">Absolute path of the file to pass to <c>dotnet-fsharplint lint</c>.</param>
/// <param name="WorkingDirectory">Directory FSharpLint runs in (project or solution folder).</param>
internal sealed record FSharpTarget(string Path, string WorkingDirectory);

/// <summary>Finds F# solutions, projects and, when neither exists, loose <c>.fs</c>/<c>.fsx</c> files.</summary>
internal static class FSharpProjects
{
    public static IReadOnlyList<FSharpTarget> Discover(string root)
    {
        var solutions = Directory.EnumerateFiles(root, "*.slnx")
            .Concat(Directory.EnumerateFiles(root, "*.sln"))
            .Order(StringComparer.Ordinal)
            .ToList();
        if (solutions.Count > 0)
        {
            return [new FSharpTarget(solutions[0], root)];
        }

        var projects = SourceFiles.Find(root, [".fsproj"]);
        if (projects.Count > 0)
        {
            return projects
                .Select(p => new FSharpTarget(p, Path.GetDirectoryName(p)!))
                .ToList();
        }

        return SourceFiles.Find(root, [".fs", ".fsx"])
            .Select(f => new FSharpTarget(f, Path.GetDirectoryName(f)!))
            .ToList();
    }
}
