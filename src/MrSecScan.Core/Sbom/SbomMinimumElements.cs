using MrSecScan.Core.Model;

namespace MrSecScan.Core.Sbom;

/// <summary>Result of checking one minimum element across the SBOM.</summary>
public sealed record SbomCheck(string Element, bool Passed, string Detail);

/// <summary>
/// Checks an SBOM against the NTIA / CISA minimum elements: supplier, component name, version,
/// unique identifier, dependency relationship, SBOM author and timestamp. Reports gaps honestly rather
/// than inventing data. See docs/compliance/requirements-matrix.md.
/// </summary>
public static class SbomMinimumElements
{
    public static IReadOnlyList<SbomCheck> Check(IReadOnlyList<Component> components, bool dependencyGraphPresent = false)
    {
        ArgumentNullException.ThrowIfNull(components);
        int Missing(Func<Component, bool> isMissing) => components.Count(isMissing);

        var noVersion = Missing(c => string.IsNullOrWhiteSpace(c.Version));
        var noPurl = Missing(c => !c.Purl.StartsWith("pkg:", StringComparison.Ordinal) || c.Purl.StartsWith("pkg:generic/", StringComparison.Ordinal));
        var noSupplier = Missing(c => c.Group is null);

        return
        [
            new("Component name", true, $"{components.Count} component(s) named."),
            new("Version", noVersion == 0, noVersion == 0 ? "All components versioned." : $"{noVersion} component(s) without a version."),
            new("Unique identifier", noPurl == 0, noPurl == 0 ? "All components have an ecosystem purl." : $"{noPurl} component(s) without an ecosystem purl."),
            new("Supplier", noSupplier == 0, noSupplier == 0
                ? "All components have a namespace/supplier."
                : $"{noSupplier} component(s) have no supplier recorded (registry metadata lookup not yet implemented)."),
            new(
                "Dependency relationship",
                dependencyGraphPresent,
                dependencyGraphPresent
                    ? "Dependency relationships recorded from lock files or resolved dependency trees."
                    : "Dependency graph not yet captured; components are listed flat."),
            new("SBOM author", true, "mrSecScan (automated)."),
            new("Timestamp", true, "Set at scan time."),
        ];
    }
}
