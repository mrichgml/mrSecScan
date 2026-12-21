# mrSecScan

An open source toolset for **static application security testing (SAST)**, **software bill of materials (SBOM)** generation and **licence compliance** scanning, built to sit inside the JetBrains ecosystem (Rider, TeamCity, YouTrack) and to run either in the cloud or on-premise.

mrSecScan aims to give teams Coverity-style code analysis and Black Duck-style composition analysis using only open source components, plus the workflow around them: triage, fixing, reporting, and a portal where people can report vulnerabilities. It is designed to help organisations meet cyber security legislation such as the EU Cyber Resilience Act, NIS2, the UK PSTI Act and the UK Cyber Security and Resilience Bill.

> **Status:** step 2 of 4 in progress. The CLI can scan C/C++, C# and Java and build SBOMs today, and a first server stores and tracks findings. See [STATUS.md](STATUS.md) for what is done and what is next.

## What it will do

| Capability | How |
|---|---|
| SAST for C#, C++, Java (plus Rust and F#) | Orchestrates open source analyzers and normalises their output to SARIF |
| SBOM generation | CycloneDX and SPDX, per build, for NuGet, Maven/Gradle, Cargo, vcpkg/Conan and vendored code |
| Known vulnerability detection | Matches SBOM components against OSV, NVD, GitHub Advisories, CISA KEV and EPSS |
| Licence compliance | Detects declared and file-level licences and checks them against a policy |
| Issue management | Deduplicated findings with triage states, suppressions and two-way YouTrack sync |
| Fixing | Rider plugin and Visual Studio extension show findings inline with fix guidance |
| CI gates | TeamCity build runner fails builds on policy violations |
| Reporting | Dashboards, SBOM/VEX/CSAF exports, compliance and audit reports |
| Vulnerability intake | Web portal for coordinated vulnerability disclosure |
| Deployment | Docker Compose, Helm, and an offline (air-gapped) mode |

## Documents

- [Architecture](docs/architecture.md)
- [Scanning engines by language](docs/engines.md)
- [Findings data model](docs/data-model.md)
- [SBOM formats](docs/sbom.md) (CycloneDX and SPDX)
- [Compliance requirements matrix](docs/compliance/requirements-matrix.md)
- [Roadmap](docs/roadmap.md)
- [Open source policy](docs/open-source-policy.md) (rules for mrSecScan's own dependencies)
- [Licence policy](docs/licence-policy.md) (how mrSecScan checks the licences of your dependencies)
- [Server](docs/server.md) (running it, uploading results, triage rules, API)
- [Deployment](docs/deployment.md) (container images, Docker Compose, Helm)
- [Release](docs/release.md) (GHCR images, signatures, SBOMs, digest pins, GPL/LGPL source)
- [TeamCity](docs/teamcity.md) (meta-runner, Kotlin DSL, what shows up in builds)
- [Perforce](docs/perforce.md) (classic depots, depot path as the branch, changelist as the commit)
- [YouTrack](docs/youtrack.md) (two-way issue sync)
- [Rider plugin](docs/rider.md)
- [Visual Studio extension](docs/visual-studio.md)
- [VEX export](docs/vex.md) (CycloneDX and CSAF)
- [Public portal](docs/portal.md) (vulnerability reports, security.txt)
- [Reporting clock](docs/reporting-clock.md) (CRA Article 14 and NIS2 deadlines)
- [Staff sign-in and roles](docs/staff-sign-in.md) (OIDC, staff pages, API key roles)
- [Compliance reports](docs/compliance-reports.md) (time to fix, NOTICE, evidence pack)
- [Architecture decision records](docs/adr/)

## Working on this project

Humans and AI agents should start with [AGENTS.md](AGENTS.md) and [STATUS.md](STATUS.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Try it (early preview)

Requires the .NET 10 SDK. Engines are optional and used when installed:

- C/C++: `clang-tidy`, `cppcheck` on PATH.
- C#: nothing extra (uses the .NET SDK's analyzers; builds the project).
- Java: run `tools/install-java-engines.sh` (needs Java 17+ and Maven), then add `~/.mrsecscan/tools/bin` to PATH.
- Rust: `cargo` and the Clippy component (`rustup component add clippy`) on PATH. Clippy builds the crate.
- F#: run `tools/install-fsharp-engine.sh` (needs the .NET SDK), then add `~/.mrsecscan/tools/bin` to PATH. FSharpLint builds the project.
- Dependencies and SBOM: `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.8.0` (needs Go 1.27+ and internet access to api.osv.dev). The dependency graph is read from `packages.lock.json` and `Cargo.lock`, and from Maven or Gradle when `mvn`/`mvnw` or `gradle`/`gradlew` is available.

```
dotnet run --project src/MrSecScan.Cli -- engines
dotnet run --project src/MrSecScan.Cli -- scan fixtures/cpp -o results.sarif --fail-on high
dotnet run --project src/MrSecScan.Cli -- scan fixtures/java -o java.sarif
dotnet run --project src/MrSecScan.Cli -- scan fixtures/rust -o rust.sarif
dotnet run --project src/MrSecScan.Cli -- scan fixtures/fsharp -o fsharp.sarif
dotnet run --project src/MrSecScan.Cli -- scan fixtures/deps -e osv-scanner -o deps.sarif --sbom bom.cdx.json --strict
dotnet run --project src/MrSecScan.Cli -- scan fixtures/deps -e osv-scanner -o deps.sarif --sbom bom.spdx.json --sbom-format spdx --strict
```

Open `results.sarif` in any SARIF viewer (for example the Qodana or SARIF plugins for JetBrains IDEs, or VS Code's SARIF Viewer).

To keep results over time, run the server (needs PostgreSQL; see [docs/server.md](docs/server.md)) and upload:

```
MRSECSCAN_API_KEY=<key> dotnet run --project src/MrSecScan.Cli -- upload results.sarif \
  --server http://127.0.0.1:5080 --project demo --branch main
```

Or run everything in containers (see [docs/deployment.md](docs/deployment.md)):

```
cd deploy/compose && ./generate-env.sh > .env && docker compose up -d --build
```
