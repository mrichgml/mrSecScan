# Architecture decision records

One file per decision: `NNNN-short-title.md` with Status (proposed / accepted / superseded), Context, Decision, Consequences. Add new ADRs rather than rewriting accepted ones.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-orchestrate-open-source-engines.md) | Orchestrate open source engines instead of writing analyzers | Accepted (agreed with project owner 2026-12-19) |
| [0002](0002-apache-2-licence.md) | Apache 2.0 licence and open-source-only dependencies | Accepted 2026-12-19 |
| [0003](0003-standard-formats.md) | SARIF, CycloneDX/SPDX, VEX and CSAF at every boundary | Proposed |
| [0004](0004-dotnet-platform.md) | .NET 10 for CLI, server and portal; Kotlin for JetBrains plugins | Accepted 2026-12-19 |
| [0005](0005-csharp-engines.md) | Roslyn .NET security analyzers for C#; defer Security Code Scan | Accepted 2026-12-19 |
| [0006](0006-sbom-and-sca.md) | OSV-Scanner for component inventory and vulnerability matching | Accepted 2026-12-19 |
| [0007](0007-server-api-and-storage.md) | Server API, PostgreSQL storage and interim API-key authentication | Accepted 2026-12-19 |
| [0008](0008-container-deployment.md) | Container images, Docker Compose and Helm for deployment | Accepted 2026-12-19 |
| [0009](0009-teamcity-integration.md) | TeamCity integration through service messages and a meta-runner | Accepted 2026-12-19 |
| [0010](0010-opengrep-rule-pack.md) | Opengrep with an own rule pack for gaps in the other engines | Accepted 2026-12-19 |
| [0011](0011-youtrack-sync.md) | YouTrack two-way sync by polling the REST API | Accepted 2026-12-19 |
| [0012](0012-rider-plugin.md) | Rider plugin as an IntelliJ Platform front-end plugin | Accepted 2026-12-19 |
| [0013](0013-vex-export.md) | VEX export in CycloneDX and CSAF from triage state | Accepted 2026-12-19 |
| [0014](0014-cross-engine-dedup.md) | Group findings that several engines report for the same problem | Accepted 2026-12-19 |
| [0015](0015-blazor-portal-and-disclosure-intake.md) | Blazor static SSR portal and public disclosure intake | Accepted 2026-12-19 |
| [0016](0016-reporting-clock.md) | Reporting clock for CRA Article 14 and NIS2 Article 23 | Accepted 2026-12-20 |
| [0017](0017-staff-sign-in.md) | OIDC sign-in for staff pages, API keys for machines, three global roles | Accepted 2026-12-20 |
| [0018](0018-visual-studio-extension.md) | Visual Studio extension with the VisualStudio.Extensibility SDK (the one licence exception) | Accepted 2026-12-20 |
| [0018](0018-rust-engines.md) | Clippy for Rust SAST, Opengrep rules for injection and TLS gaps | Accepted 2026-12-20 |
| [0019](0019-fsharp-engines.md) | FSharpLint for F# SAST | Accepted 2026-12-20 |
| [0020](0020-project-role-grants.md) | Optional per-project role grants, with global roles as the fallback | Accepted 2026-12-20 |
| [0021](0021-sbom-dependency-graph.md) | Dependency graph from lock files and resolved Maven and Gradle trees | Accepted 2026-12-20 |
| [0022](0022-offline-osv-and-kev.md) | Offline OSV databases and scheduled KEV refresh | Accepted 2026-12-20 |
| [0023](0023-csaf-provider.md) | CSAF provider directory with OpenPGP signatures | Accepted 2026-12-20 |
| [0024](0024-release-images.md) | Publish signed images to GHCR on a version tag | Accepted 2026-12-21 |
| [0025](0025-per-language-scanner-images.md) | Per-language scanner images, with the all-in-one image kept | Accepted 2026-12-21 |
