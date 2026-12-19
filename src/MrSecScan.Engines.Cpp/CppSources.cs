using MrSecScan.Core.Engines;

namespace MrSecScan.Engines.Cpp;

internal static class CppSources
{
    public static readonly string[] Extensions = [".c", ".cc", ".cpp", ".cxx", ".c++"];

    public static IReadOnlyList<string> Find(ScanContext context) => SourceFiles.Find(context.Root, Extensions);

    public static IEnumerable<IReadOnlyList<string>> Batches(IReadOnlyList<string> files, int size)
    {
        for (var i = 0; i < files.Count; i += size)
        {
            yield return files.Skip(i).Take(size).ToList();
        }
    }
}
