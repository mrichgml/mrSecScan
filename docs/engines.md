# Scanning engines

Candidate open source engines for each capability. Licences listed are as understood at the time of writing and **must be re-verified** (and recorded in `policy/approved-components.yaml`) when an engine is adopted. All engines run as separate processes or containers, never linked into mrSecScan code, so copyleft engines (GPL/LGPL) do not affect mrSecScan's Apache 2.0 licence. See [ADR 0002](adr/0002-apache-2-licence.md).

Engine images and binaries are pinned by digest/checksum, never by mutable tag.

## SAST by language

| Language | Priority | Engines | Licence | Notes |
|---|---|---|---|---|
| All | — | Opengrep v2.2.0 + mrSecScan rule pack (`rules/opengrep`, Apache-2.0) | LGPL-2.1 | **Adopted** (ADR 0010). Own rules only; do **not** use Semgrep's registry rules (not under an open licence). CI and the scanner images check the `opengrep_linux_x86` binary against the SHA-256 in `tools/ci/opengrep.sha256` and verify the release cosign signature with `tools/ci/verify-opengrep.sh` (certificate identity pinned to the Opengrep rolling-release workflow). The pack covers C#, Java, C++, Rust and generic secrets, including deserialization, XXE, path traversal, weak crypto, hard-coded secrets, SSRF, weak JWT validation and log injection. See `rules/opengrep/README.md` |
| C# | Must | Roslyn .NET analyzers (CA security rules) | MIT | **Adopted** (ADR 0005). `AnalysisModeSecurity=All`, SARIF error log read through `SarifImporter`, CA3xxx taint rules |
| C# | — | Security Code Scan | LGPL-3.0 | **Deferred** (ADR 0005): no release since 2022 |
| C++ | Must | Clang Static Analyzer (via `clang-tidy`) — **adopted** | Apache-2.0 WITH LLVM-exception | Deepest open source C++ analysis; path-sensitive, needs compile database |
| C++ | Must | Cppcheck — **adopted** | GPL-3.0 | Run as separate tool only |
| C++ | Should | Flawfinder | GPL-2.0 | Fast pattern-based checks for risky APIs |
| Java | Must | SpotBugs 4.10.5 + Find Security Bugs 1.14.0 — **adopted** | LGPL-2.1 / LGPL-3.0 | Bytecode analysis with taint tracking; installed from Maven Central by `tools/install-java-engines.sh` |
| Java | Should | PMD 7.30.0 — **adopted** (security ruleset) | BSD-style | Source analysis; no build needed |
| Rust | Nice | Clippy 0.1.100 (Rust 1.100.1) — **adopted** | MIT / Apache-2.0 | **Adopted** (ADR 0018). `cargo clippy --message-format=json`; only security-relevant lints are mapped. Needs a Cargo build of the scanned crate |
| Rust | Nice | cargo-geiger | MIT / Apache-2.0 | Measures `unsafe` usage; not adopted |
| F# | Nice | FSharpLint 0.27.2 (`dotnet-fsharplint`) — **adopted** | MIT | **Adopted** (ADR 0019). MSBuild output mapped to SARIF; defect, exception-handling and partial-function rules only. Needs a build of the scanned project. Opengrep has no F# language support |
| F# | Nice | F# Analyzers SDK | MIT | Framework for custom analyzers; not adopted (no security rule pack) |

**Gap to Coverity:** Coverity's strengths are inter-procedural, path-sensitive analysis (especially for C/C++). Clang Static Analyzer is the closest open source equivalent. Longer term options: cross-translation-unit analysis with CodeChecker (Apache-2.0 WITH LLVM-exception), and more custom Opengrep taint rules. Tracked in the roadmap.

## SBOM and composition analysis

| Ecosystem | SBOM source | Tool | Licence |
|---|---|---|---|
| NuGet (C#, F#) | `packages.lock.json`, project assets | CycloneDX .NET, Syft | Apache-2.0 |
| Maven / Gradle | Resolved dependency tree | CycloneDX Maven/Gradle plugins, Syft | Apache-2.0 |
| Cargo | `Cargo.lock` | cargo-cyclonedx, Syft; **OSV-Scanner already extracts crates.io packages from `Cargo.lock`** (verified 2026-12-20 on `fixtures/rust`) | Apache-2.0 |
| vcpkg / Conan | Manifests and lock files | Syft, cdxgen | Apache-2.0 |
| Vendored C/C++ source | File-level scan | ScanCode Toolkit | Apache-2.0 (data CC-BY-4.0) |
| Container images | Image layers | Syft | Apache-2.0 |

**Adopted (ADR 0006):** OSV-Scanner 2.8.0 (Apache-2.0) provides the component inventory and vulnerability matching; mrSecScan writes the CycloneDX 1.6 SBOM, can export the same inventory as SPDX 2.3 JSON, and groups GHSA/CVE aliases. **Dependency graph (ADR 0021):** NuGet `packages.lock.json` and `Cargo.lock` are parsed directly; Maven and Gradle graphs come from `dependency:tree` and `gradle dependencies`. Product scans still use OSV-Scanner, not Syft. Release CI uses Syft 1.58.0 to write a CycloneDX SBOM of each published image (ADR 0024). See [sbom.md](sbom.md) and [release.md](release.md).

**Gap to Black Duck:** Black Duck's snippet matching relies on a proprietary knowledge base of open source code. The open alternative is ScanCode file-level licence/copyright detection plus hash matching against package registries. Undeclared copied code will be found less reliably; this is a known limitation to document for users.

## Licence detection

| What | Tool | Licence |
|---|---|---|
| Declared package licences | Syft / cdxgen / ecosystem metadata | Apache-2.0 |
| File-level licence text and copyright | ScanCode Toolkit | Apache-2.0 |
| Policy evaluation | mrSecScan policy engine using SPDX expressions | — |
| Reference (optional) | OSS Review Toolkit (ORT) for ideas/compatibility | Apache-2.0 |

## Vulnerability and licence data

| Source | Use | Terms |
|---|---|---|
| OSV.dev | Primary advisory feed across ecosystems | CC-BY-4.0 (per-source terms vary) |
| NVD | CVE details, CVSS, CPE | Public domain (US gov), attribution requested |
| GitHub Advisory Database | Advisories with ecosystem ranges | CC-BY-4.0 |
| CISA KEV | "Known exploited" flag, drives CRA reporting prompts | CC0 |
| FIRST EPSS | Exploit probability for prioritisation | Free use with attribution |
| SPDX License List | Licence identifiers and texts | CC0 |
