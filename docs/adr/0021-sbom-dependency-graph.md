# ADR 0021: Dependency graph from lock files and resolved Maven and Gradle trees

Status: Accepted 2026-12-20

## Context

ADR 0006 left the SBOM dependency graph as a gap. The CycloneDX document listed components flat, SPDX listed packages without `DEPENDS_ON`, and the NTIA/CISA minimum-elements check reported the dependency relationship as missing. Syft and the CycloneDX ecosystem plugins were deferred. OSV-Scanner remains the component inventory; it does not give mrSecScan a graph it owns.

The ecosystems this product already scans expose the graph in files or in the output of tools that are already open source:

- NuGet `packages.lock.json` records direct packages and each package's resolved children.
- `Cargo.lock` records each crate's dependencies.
- Maven has no single lock file in common use. `mvn dependency:tree` prints the resolved tree.
- A Gradle lock file lists versions and configurations, not parent and child edges. `gradle dependencies` prints the resolved tree.

## Decision

- mrSecScan reads the graph itself. It parses `packages.lock.json` and `Cargo.lock`, and it runs Maven and Gradle as separate processes: `mvn org.apache.maven.plugins:maven-dependency-plugin:3.11.0:tree`, or the project `mvnw`, and `gradle dependencies`, or the project `gradlew`.
- No new library is linked. Maven and Gradle stay outside the mrSecScan process. Their licences were rechecked on 2026-12-20: Apache Maven is Apache-2.0 (Apache Software Foundation licence page) and Gradle is Apache-2.0 (gradle.org licence, the Gradle `LICENSE` file).
- The CycloneDX 1.6 SBOM gets a `dependencies` section. The product is `root-component`. SPDX 2.3 gets `DEPENDS_ON` relationships. Converting between the two formats keeps those edges.
- The minimum-elements check reports the dependency relationship as present when at least one of those sources was read. When none was read, the gap stays.
- Syft stays deferred for container images and binaries.

## Consequences

- A Maven graph needs `mvn` or `mvnw`. A Gradle graph needs `gradle` or `gradlew`. The scanner image includes Maven and does not include Gradle, so a Gradle scan in that image records the graph only when the project ships a wrapper.
- Running Maven or Gradle executes the project's build logic. That is the same trust boundary as the existing Java and .NET engines, which already build the scanned project.
- Edges are written only for packages that are also in the component inventory. A package the inventory missed does not appear as a dangling reference.
- `fixtures/sbom-graph` holds a NuGet lock file, a Cargo lock file, a Maven tree and a Gradle tree for the parser tests.
