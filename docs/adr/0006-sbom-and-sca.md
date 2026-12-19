# ADR 0006: OSV-Scanner for component inventory and vulnerability matching

**Status:** Accepted, 2026-12-19 (agent decision within the agreed plan; owner may revisit)

## Context
Step 2 needs an SBOM per scan and known-vulnerability matching across NuGet, Maven/Gradle, Cargo, vcpkg/Conan and more. docs/engines.md listed Syft, CycloneDX ecosystem plugins, Grype and OSV-Scanner. OSV-Scanner (Apache-2.0) is already adopted for our own CI, extracts packages from lock files and manifests for many ecosystems (via OSV-SCALIBR), resolves Maven transitive dependencies, and matches against OSV.dev, which aggregates GitHub, NVD-linked and ecosystem advisories.

## Decision
- Use OSV-Scanner's JSON output (`--all-packages`) as the single source for both the component inventory and vulnerability matches.
- mrSecScan writes the SBOM itself (CycloneDX 1.6) so we own the format, the vulnerability section and the minimum-elements check, rather than passing through a tool's SBOM.
- Group advisories using OSV's alias groups, so GHSA and CVE entries for the same issue become one finding.
- CISA KEV (`--kev`) flags actively exploited CVEs and raises severity.
- Syft and Grype are deferred. Revisit for container images and binaries, and for dependency graphs.

## Consequences
- Needs network access to api.osv.dev (and api.deps.dev for Maven resolution). Offline mode exists (`MRSECSCAN_OSV_OFFLINE=1`) but offline database bundles are future work for air-gapped installs.
- The SBOM lists components flat; the dependency relationship minimum element is reported as a gap until a graph source is added.
- `--strict` makes CI fail if the vulnerability database could not be reached, so a gate never passes on incomplete data.
