namespace MrSecScan.Core.Model;

/// <summary>A third-party package found in the scanned code (an SBOM entry).</summary>
/// <param name="Purl">Package URL, e.g. pkg:nuget/Newtonsoft.Json@13.0.3.</param>
/// <param name="Ecosystem">OSV ecosystem name, e.g. NuGet, Maven, crates.io.</param>
/// <param name="Group">Namespace part (Maven groupId), if any.</param>
/// <param name="Name">Package name without the group.</param>
/// <param name="SourcePath">Manifest or lock file the package was found in, relative to the scan root.</param>
/// <param name="DependencyGroups">Scopes such as "provided", "dev", "test".</param>
/// <param name="Licences">SPDX identifiers or expressions, when known.</param>
public sealed record Component(
    string Purl,
    string Ecosystem,
    string? Group,
    string Name,
    string Version,
    string SourcePath,
    IReadOnlyList<string> DependencyGroups,
    IReadOnlyList<string> Licences);
