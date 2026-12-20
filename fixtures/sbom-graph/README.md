# SBOM dependency-graph fixtures

Lock files and captured dependency trees used to test CycloneDX `dependencies` and SPDX `DEPENDS_ON` relationships. Nothing here is built as part of the product.

| Path | Source | What the graph should show |
|---|---|---|
| `nuget/packages.lock.json` | `dotnet restore` with `RestorePackagesWithLockFile` | JsonSchema.Net 8.0.5 depends on JsonPointer.Net 6.0.1, which depends on Humanizer.Core and Json.More.Net. Newtonsoft.Json 12.0.1 is a direct package with no children. |
| `cargo/Cargo.lock` | Copy of `fixtures/rust/Cargo.lock` | The local crate depends on `time` 0.1.44, which depends on `libc`, `wasi` and `winapi`. |
| `maven/pom.xml` and `maven/dependency-tree.txt` | `mvn org.apache.maven.plugins:maven-dependency-plugin:3.11.0:tree` | `log4j-core` 2.14.1 depends on `log4j-api` 2.14.1. The text file is the plugin output used by parser tests. A scan runs Maven when `mvn` is installed. |
| `gradle/build.gradle` and `gradle/dependencies.txt` | `gradle dependencies --configuration runtimeClasspath` | The same Log4j edge as the Maven fixture. The text file is used by parser tests. A scan runs Gradle or the project wrapper when one is available. |
