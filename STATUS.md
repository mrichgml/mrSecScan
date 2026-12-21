# Project status

**Single source of truth for what is done and what is next.** Every agent or human who changes the project updates this file in the same commit. Newest log entries at the top.

Last updated: 2026-12-21 by Auto (Composer), per-language scanner images (`cursor/per-language-scanner-images-a80e`).

## Current phase

**All four planned steps are complete** (step 4 finished with PR 18, compliance reports). Work now follows the backlog below and owner requests.
Done on main: Visual Studio extension (PR 20, ADR 0018).
Step 4 (portal and reporting): portal + security.txt (PR 15), reporting clock (PR 16), staff sign-in (PR 17), compliance reports (PR 18). Step 3 (triage, YouTrack, Rider) is feature-complete with PR 14. Step 2 (core scanning service) is feature-complete; its open backlog items stay listed below.
Step 1 (foundation and compliance map) is complete.
Done on main: .NET solution, core model, fingerprinting, SARIF writer, C++ engines, CLI, tests, build CI (PR 1).
Done on main: C# scanning (PR 2).
Done on main: Java scanning (PR 3).
Done on main: SBOM and known-vulnerability matching (PR 4).
Done on main: licence policy engine (PR 5).
Done on main: server API + PostgreSQL + CLI upload (PR 6).
Done on main: container images, Docker Compose and Helm (PR 7).
Done on main: TeamCity integration (PR 8).
Done on main: Opengrep engine and rule pack (PR 9). Step 2 feature list complete.
Done on main: Rust SAST (Clippy, Opengrep Rust rules, `fixtures/rust`) (PR 19).
Done on main: F# SAST (FSharpLint adapter, `fixtures/fsharp`) (PR 21).
Done on main: more Opengrep rules for C#, Java and C++ (PR 22).
Done on main: official schema tests for SARIF, CycloneDX and CSAF (PR 23).
Done on main: xUnit v3 migration (PR 24).
Done on main: Helm chart hardening (PR 25).
Done on main: EF Core version check and findings `path` filter (PR 26).
Done on main: OpenAPI document for the `/api` routes (PR 27).
Done on main: admin API key create, list and revoke (PR 28).
Done on main: SPDX 2.3 JSON export (PR 29).
Done on main: Roslyn SARIF importer refactor and Opengrep SHA-256 pin (PR 30).
Done on main: VEX justification in the Rider and Visual Studio triage forms, and severity and engine filters on both findings lists (PR 31).
Done on main: SBOM component tables, `GET /api/components?purl=` and the staff component search (PR 32).
Done on main: concurrent uploads for a new project, and scan list paging (PR 33).
Done on main: SMTP email, Teams webhook format, per-project webhooks and an optional daily digest (PR 34).
Done on main: staff findings browser, triage on the finding page, and starting a reporting-clock case from a portal report (PR 35).
Done on main: Opengrep rules for weak JWT validation and log injection, and cosign verification of the Opengrep release (PR 36).
Done on main: optional Helm HorizontalPodAutoscaler and `values.schema.json` (PR 37).
Done on main: Perforce classic depot paths as the TeamCity branch, and `upload --fail-on-new` (PR 38).
Done on main: TeamCity personal builds of shelved Perforce changelists, and the changelist that introduced and fixed each finding (PR 39).
Done on main: Rider and Visual Studio find the repository root from `.mrsecscan`, then the `P4CONFIG` file, then `.git`, then the solution or project folder (PR 40).
Done on main: pull-request CI jobs run only when their files change, and superseded PR runs are cancelled (PR 41).
Done on main: Windows CLI path handling and a windows-2025 CI job (PR 42).
Done on main: optional per-project role grants for OIDC users, groups and API keys (PR 44).
Done on main: SBOM dependency graph from NuGet and Cargo lock files and from Maven and Gradle dependency trees (PR 45).
Done on main: offline OSV database download, `scan --offline-db`, and scheduled server KEV refresh (PR 46).
Done on main: CSAF provider directory, OpenPGP signatures, and a signed evidence-pack manifest (PR 47).
Done on main: release workflow for GHCR images, cosign signatures, image SBOMs, digest pins and the GPL/LGPL source offer (PR 48).
In review: per-language scanner images, on branch `cursor/per-language-scanner-images-a80e`.

## Owner requirements (do not drop)

- SAST + SBOM + licence scanning, comparable to Coverity SAST and Black Duck.
- Fully open source; no proprietary libraries. Apache 2.0 (confirmed).
- JetBrains ecosystem: Rider plugin, YouTrack integration, TeamCity integration.
- Languages: C#, C++, Java (must); Rust, F# (nice to have).
- End to end: find, manage/triage, fix, report.
- Web portal for vulnerability submission.
- Runs in cloud or on-premise.
- Supports compliance with UK, EU and other cyber security legislation.
- Always keep this record current so another AI agent can continue the work.

## Done

- [x] Private GitHub repo `mrichgml/mrSecScan` created (owner can make it public).
- [x] Apache 2.0 LICENSE, NOTICE.
- [x] Architecture draft — `docs/architecture.md`.
- [x] Engine candidates per language with licences and gaps — `docs/engines.md`.
- [x] Findings data model + JSON Schema — `docs/data-model.md`, `schemas/finding.schema.json`.
- [x] Compliance requirements matrix (CRA, NIS2, PSTI, UK CS&R Bill, US SSDF/SBOM, BSI, IEC 62443) — `docs/compliance/requirements-matrix.md`.
- [x] Open source policy + licence allowlist + component register — `docs/open-source-policy.md`, `policy/`.
- [x] CI dependency licence/vulnerability check (OSV-Scanner 2.8.0) — `.github/workflows/dependency-check.yml`.
- [x] ADRs 0001–0004 — `docs/adr/`.
- [x] SECURITY.md, CONTRIBUTING.md, AGENTS.md, this file.

## Decisions waiting for the owner

- OASIS SARIF and CSAF JSON schemas are vendored unmodified under `tests/schemas` for offline tests. Their notice allows copying if the files stay unchanged, but it is not CC0, CC-BY, public domain or an OSI licence, which `docs/open-source-policy.md` asks of data. Confirm that vendoring these schemas for tests is acceptable.

## Owner actions pending

- The repository is **public** since 2026-12-20 (history checked first: no secrets or personal data, only fake test values and noreply emails). Agents cannot change repository settings through the API proxy, so the owner should turn these on in Settings → Security (Advanced Security / Code security):
  - Private vulnerability reporting (owner approved 2026-12-19; SECURITY.md's reporting route needs it).
  - Secret scanning and push protection.
  - Dependabot alerts.
  - Optionally a ruleset for `main` that requires the `build-test` check and pull requests.

## Next up (Step 2: Core scanning service)

Order matters; C++ first because it has the biggest gap to Coverity.

- [x] Solution skeleton (`MrSecScan.slnx`, .NET 10): `src/MrSecScan.Core`, `src/MrSecScan.Engines.Cpp`, `src/MrSecScan.Cli`, `tests/MrSecScan.Tests`; `build.yml` workflow.
- [x] Engine adapter interface (`IEngineAdapter`), process runner (no shell), unified severity + CWE floor.
- [x] SARIF 2.1.0 writer with `partialFingerprints` (`mrSecScan/v1`).
- [x] Fingerprinting v1 per `docs/data-model.md` (`Fingerprinting/Fingerprinter.cs`).
- [x] C++ fixture `fixtures/cpp` with 8 planted defects + `expected.json`; fixture regression tests.
- [x] C++ adapters: clang-tidy (Clang Static Analyzer + CERT + bugprone + format-security), Cppcheck (XML v2). All 8 defects detected.
- [x] CLI: `mrsecscan scan [path] -o file.sarif --engines --compile-commands --fail-on`, `mrsecscan engines`.
- [x] Move tests to xunit.v3 (drops xunit.abstractions and its licence override in `osv-scanner.toml`; adds dynamic skip). Both test projects use xunit.v3.mtp-off 4.0.4 and xunit.runner.visualstudio 4.0.2. `[RequiresPostgresFact]`, `[RequiresToolFact]`, `[RequiresToolTheory]` and `[RequiresOnlineFact]` still skip when the dependency is missing. Merged (PR 24).
- [x] Validate SARIF output against the official JSON schema in tests. Schemas and licence notes are in `tests/schemas`.
- [x] Cross-engine deduplication (same defect reported by clang-tidy and Cppcheck) — server-side correlation by path+line+CWE. Done in PR 14.
- [ ] Test C++ adapters with a real CMake project using `compile_commands.json`.
- [x] Windows support check (paths, PATHEXT) for TeamCity Windows agents. Finding paths use forward slashes. Drive letters, backslashes and SARIF `file:` URIs are normalised before fingerprinting. Engine lookup uses `PATHEXT`. A cppcheck that cannot load `std.cfg` is skipped so the next copy on `PATH` is used. CI job `windows-cli` on windows-2025 builds the CLI, installs official Cppcheck 2.14.0 (MSI SHA-256 pinned), and runs tests that do not need PostgreSQL or a Linux-only engine.
- [x] C# adapter: Roslyn .NET security analyzers incl. CA3xxx taint rules (`src/MrSecScan.Engines.DotNet`). Security Code Scan deferred (ADR 0005). Fixture `fixtures/csharp`: 9 of 14 planted defects found; 5 recorded as `knownMisses`.
- [x] Opengrep rules for the 5 C# known misses (cert validation callback, XmlUrlResolver XXE, command injection and path traversal from console input, open redirect). `fixtures/csharp` knownMisses is now empty.
- [ ] Roslyn adapter runs a real build: provide a container/sandbox mode before scanning untrusted repos.
- [x] Java adapters: SpotBugs 4.10.5 + Find Security Bugs 1.14.0, PMD 7.30.0 (`src/MrSecScan.Engines.Java`), installed by `tools/install-java-engines.sh` from Maven Central. Fixture `fixtures/java`: all 14 planted defects found.
- [x] Shared SARIF importer (`Core/Sarif/SarifImporter.cs`): uriBaseId resolution, CWE from taxonomy relationships, level mapping. Use it for future SARIF-native engines (e.g. Opengrep).
- [x] Refactor Roslyn adapter onto `SarifImporter`. Security-category rules and known CA rules are kept, with CWE fallbacks from `RoslynCwes`. The C# fixture still reports the same 9 Roslyn findings.
- [ ] Java: Gradle projects get no aux classpath (SpotBugs may miss some taint sources); add `gradle dependencies` export.
- [x] Opengrep adapter (`src/MrSecScan.Engines.Opengrep`, JSON output, CWE and severity from rule metadata) + rule pack `rules/opengrep` (Apache-2.0, 16 rules: C# 7, Java 3, C++ 3, generic secrets 3; see its README) with rule tests run by `opengrep test` in CI. Rules ship with the CLI and in the scanner image; `MRSECSCAN_OPENGREP_RULES` overrides. ADR 0010. Fixture detections: C# 7, Java 5, C++ 2. 174 tests passing locally (Opengrep fixture tests run in CI; they passed locally against the Semgrep CE shim).
- [x] Rust SAST: Clippy adapter (`src/MrSecScan.Engines.Rust`) reads `cargo clippy --message-format=json` and maps security-relevant lints to SARIF. Opengrep rules for Rust (hard-coded credentials, `sh -c`, SQL `format!`, TLS verification disabled) with rule tests. Fixture `fixtures/rust` with planted bugs and `expected.json`. ADR 0018. Clippy 0.1.100 / Rust 1.100.1 pinned in CI and the scanner image.
- [x] OSV-Scanner 2.8.0 already reads `Cargo.lock`: on `fixtures/rust` it found 6 crates.io packages from the lock file and reported `time` 0.1.44 as RUSTSEC-2020-0071 / GHSA-wcg3-cvx6-7396 (`pkg:cargo/time@0.1.44`, source `Cargo.lock`).
- [x] F# SAST: FSharpLint 0.27.2 adapter (`src/MrSecScan.Engines.FSharp`) runs `dotnet-fsharplint --format msbuild lint` and maps defect, exception-handling, partial-function and sync-over-async rules to SARIF. Fixture `fixtures/fsharp` with planted bugs and `expected.json`. ADR 0019. MIT licence verified 2026-12-20 and recorded in `policy/approved-components.yaml`.
- [x] More Opengrep rules for C#, Java and C++: deserialization (BinaryFormatter, ObjectInputStream/XMLDecoder, Jackson default typing), XXE (libxml2), path traversal, weak crypto (MD5/SHA-1/DES), hard-coded secrets, and SSRF. Each rule has CWE metadata and positive/negative tests. Fixture detections added where planted defects already existed. Opengrep has no F# language support, so F# injection rules wait on the engine.
- [x] Weak JWT validation and log injection rules for C#, Java and Rust, with CWE metadata and `opengrep test` cases. Written for this pack; Semgrep Registry rules were not copied.
- [x] Pin the Opengrep binary by SHA-256 in CI and the scanner image. Both download `opengrep_linux_x86` v2.2.0 and fail if the hash differs from `tools/ci/opengrep.sha256` (`c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74`, matching the GitHub release asset digest checked 2026-12-20).
- [x] Verify the Opengrep cosign signature (CI and scanner image). `tools/ci/verify-opengrep.sh` checks the binary, signature and certificate hashes and runs cosign v3.1.7 with the certificate identity pinned to the Opengrep rolling-release workflow. Checked locally against the v2.2.0 release on 2026-12-20: the real binary verified, a modified binary failed.
- [x] SBOM: CycloneDX 1.6 writer (`Core/Sbom/CycloneDxWriter.cs`) with vulnerabilities section; NTIA/CISA minimum-elements check printed by the CLI (`--sbom`). ADR 0006.
- [x] Vulnerability matching via OSV-Scanner (`src/MrSecScan.Engines.Sca`), GHSA/CVE alias grouping, fixed versions, CWE, CVSS bands, CISA KEV flag (`--kev`), dependency fingerprint ignores version. `--strict` fails CI on incomplete data. Fixture `fixtures/deps` (Log4Shell, Newtonsoft.Json).
- [x] SBOM dependency graph. CycloneDX `dependencies` and SPDX `DEPENDS_ON` come from NuGet `packages.lock.json`, `Cargo.lock`, `mvn dependency:tree` and `gradle dependencies`. The minimum-elements check drops the dependency-graph gap when one of those sources was read. ADR 0021. Fixtures in `fixtures/sbom-graph`.
- [ ] Supplier names from registry metadata for NuGet/Cargo (Maven uses groupId).
- [x] SPDX 2.3 export. CLI `--sbom-format spdx` writes SPDX 2.3 JSON. `GET /api/scans/{id}/sbom?format=spdx` converts the stored CycloneDX SBOM. Tests validate the output against the official SPDX 2.3 JSON schema. See `docs/sbom.md`. SPDX 3.0 is still open.
- [ ] SPDX 3.0 export.
- [x] Offline OSV databases for air-gapped installs and scheduled KEV refresh. `mrsecscan download-db --ecosystems … --output <folder>` downloads OSV ecosystem zips and the CISA KEV catalogue. `scan --offline-db <folder>` uses OSV-Scanner `--offline` against that folder only and loads `kev.json`. The server refreshes KEV every 24 hours (or from `MrSecScan:Kev:SourceFile`) and flags matching dependency findings. ADR 0022. EPSS download stays open.
- [ ] Scheduled EPSS download.
- [x] Validate CycloneDX output against the official schema in tests. The same tests also check CSAF 2.0 VEX against the official CSAF schema. An empty CSAF export now omits the `vulnerabilities` array, because the schema requires at least one item when that array is present.
- [x] Licence policy engine (`Core/Licensing`): SPDX expression parser (AND/OR/WITH, deprecated ids), YAML policy with allowed/review/forbidden/unlisted/unknown, ignored scopes, expiring per-component overrides; built-in conservative default. Licence data from deps.dev via OSV-Scanner `--licenses`. Findings `licence-forbidden` (high), `licence-review`/`licence-unknown` (medium). CLI `--licence-policy`, `--no-licence-check`. Docs: `docs/licence-policy.md`, example `docs/examples/licence-policy.yaml`. (The repo's own `policy/licence-policy.yaml` stays the policy for mrSecScan's own dependencies.)
- [ ] File-level licence detection for vendored C/C++ code (ScanCode Toolkit).
- [ ] Licence compatibility analysis (e.g. Apache-2.0 into GPL-2.0-only). NOTICE generation done in step 4 (components and licences; copyright lines still manual).
- [x] Server API + PostgreSQL schema (`src/MrSecScan.Server`, EF Core 10 + Npgsql, migrations at start-up): projects, scans (SARIF/SBOM stored as jsonb), findings keyed by fingerprint, append-only triage history. Default-branch scans mark fixed/reopened (only for engines that ran); branch scans never fix. Triage API with reason/expiry rules. API-key auth (SHA-256 hashes in config). ADR 0007, `docs/server.md`.
- [x] CLI `mrsecscan upload` (key from `MRSECSCAN_API_KEY`, https required except localhost). CI runs a server smoke test (start server, upload fixture results).
- [x] OIDC sign-in for people and API key roles (step 4, ADR 0017). Optional per-project grants are in ADR 0020; global roles remain the fallback.
- [x] API key management (create/revoke via API with hashed storage in DB). Admin routes `GET`/`POST /api/api-keys` and `POST /api/api-keys/{id}/revoke`. The database stores only the SHA-256 hash. The plaintext key is returned once, on creation. Configuration keys keep working. Migration `ApiKeys`.
- [ ] Move stored SARIF/SBOM to object storage with retention.
- [x] Scan list paging. `GET /api/projects/{id}/scans` accepts `skip` and `take` (default take 100, maximum 500), newest first.
- [x] Accepted-risk expiry job: done in step 3 (see below).
- [x] Store SBOM components in tables and query which projects use a package. Each default-branch SBOM is stored in `SbomComponents` (migration `SbomComponents`). `GET /api/components?purl=` and `/staff/components` accept a package URL prefix, an exact version, or a version range.
- [ ] Dependency and licence findings views.
- [x] OpenAPI description for the API (for the Rider plugin and YouTrack sync clients). `GET /openapi/v1.json` lists the `/api` routes and the `X-Api-Key` security scheme. Built with Microsoft.AspNetCore.OpenApi 10.0.16 and Microsoft.OpenApi 2.13.1, both MIT.
- [x] Concurrent uploads for a new project no longer fail when both try to insert the same project name. The upload retries after the unique index rejects the second insert and uses the project the other upload created.
- [x] Container images: `deploy/docker/server.Dockerfile` (non-root runtime) and `deploy/docker/scanner.Dockerfile` (CLI + all engines, non-root). Optional build-time CA secret and proxy args for corporate proxies. ADR 0008, `docs/deployment.md`.
- [x] Docker Compose (`deploy/compose`): PostgreSQL on an internal network, server bound to localhost and read-only, scanner as an on-demand profile; `generate-env.sh` creates secrets. Tested end to end locally (scan in container, upload).
- [x] Helm chart (`deploy/helm/mrsecscan`): server Deployment with probes and hardened pod security, external PostgreSQL via Secret, API-key Secret, Ingress, optional dev-only PostgreSQL. Lints locally; CI installs it into kind (`.github/workflows/deploy.yml`).
- [x] Helm hardening: non-root securityContext with uid 1654, read-only root filesystem and dropped capabilities; NetworkPolicies; PodDisruptionBudget; resource defaults; configurable liveness and readiness probes; optional ServiceMonitor (off until the server exposes metrics). Chart version 0.2.0.
- [x] Server `/health/live` liveness endpoint (no DB check); `/health` is readiness. CLI `upload --allow-http` for private networks.
- [x] Publish images to GHCR on release: cosign signatures, image SBOMs, digest pinning, GPL/LGPL source offer for redistributed engines. Tag `v*` runs `.github/workflows/release.yml`. Images go to GHCR, cosign signs each digest keyless, Syft writes a CycloneDX 1.6 SBOM that cosign attests, and the GitHub Release carries digest-pinned Compose and Helm files plus corresponding source. ADR 0024, `docs/release.md`.
- [x] Slimmer per-language scanner images. `deploy/docker/scanner.Dockerfile` builds `mrsecscan-scanner-base`, `-cpp`, `-dotnet`, `-java` and `-rust`, and the default target stays the all-in-one `mrsecscan-scanner`. Compose, Helm (`scanner.image`) and the TeamCity meta-runner can choose an image. The release workflow builds, pushes, signs and attests an SBOM for every scanner image. Roslyn is available only when the `dotnet` host belongs to an SDK, so the runtime-based images do not claim the C# engine. ADR 0025. Local `docker images` sizes: base 746 MB, java 1.31 GB, cpp 1.53 GB, dotnet 1.85 GB, rust 1.91 GB, all-in-one 4.09 GB.
- [ ] Object storage (S3/MinIO) option in Compose and Helm once SARIF/SBOM move out of PostgreSQL.
- [x] Helm: optional HorizontalPodAutoscaler (off by default) and `values.schema.json` covering every value in `values.yaml`. Chart version 0.3.0. NetworkPolicy and PodDisruptionBudget were already done.
- [x] TeamCity integration (ADR 0009, `docs/teamcity.md`): CLI prints service messages (`--teamcity`, automatic when `TEAMCITY_VERSION` is set) for Code Inspection results, build statistics, build problems (gate, strict, upload) and artifacts; upload adds new/fixed/reopened to the build status. Meta-runner `deploy/teamcity/mrSecScan_Scan.xml` (runs in the scanner image, uploads to the server) and Kotlin DSL example. CI runs the meta-runner script in the scanner image (`tools/ci/run-teamcity-meta-runner.py`).
- [ ] Owner: try the meta-runner on a real TeamCity server (not possible from the agent sandbox).
- [ ] Native TeamCity plugin (Kotlin): confirm the TeamCity Open API licence first (ADR 0009), then runner settings page, report tab, server-side quality gate.
- [ ] TeamCity commit status / PR comments with new findings (needs server diff of findings between branch and default branch).
- [x] Perforce classic depots with TeamCity: `mrsecscan.branch` (default `%teamcity.build.branch%`) so a build configuration can send a depot path such as `//depot/Product/MAIN`; `%build.vcs.number%` is the changelist. The server matches depot paths, including a trailing `/` or `/...`, as the default branch. `upload --fail-on-new` fails only when the upload creates new findings at or above that severity, and prints a TeamCity build problem. See `docs/perforce.md`.
- [x] TeamCity personal builds of shelved changelists: upload as `shelf/<CL>`, never fix or reopen findings, and report only new findings. Each finding records the changelist that introduced it and the one that fixed it. Merged (PR 39).

## Next up (Step 3: triage, YouTrack, Rider)

- [x] YouTrack two-way sync (ADR 0011, `docs/youtrack.md`): per-project settings (`PUT /api/projects/{id}/youtrack`), issue creation at or above a severity with fingerprint duplicate guard and creation cap, fixed/reopened pushed as YouTrack commands with comments, YouTrack state changes mapped to audited triage (actor `youtrack`), background worker + `POST .../youtrack/sync`. Tests use an in-memory fake YouTrack. Merged (PR 10).
- [ ] Owner: try the sync against a real YouTrack project (not possible from the agent sandbox).
- [ ] YouTrack: webhook/workflow for instant updates, copy comments, multiple YouTrack instances, per-project state maps.
- [x] Rider plugin (ADR 0012, `docs/rider.md`, `plugins/rider`): findings tool window with fix guidance, gutter and error-stripe marks, triage dialog (server audit trail), refresh from server, local scan via the CLI matched to server state by fingerprint, load any SARIF file, API key in the IDE password safe. Front end only, platform APIs only (also runs in IDEA/CLion). CI builds the zip and runs the Plugin Verifier. Merged (PR 11). The tool window now filters by severity and engine, and the triage dialog can send an optional VEX justification on dependency findings. The plugin finds the repository root from the nearest `.mrsecscan` folder, then the file named by `P4CONFIG`, then `.git`, then the project folder (33 unit tests in `plugins/rider/core`).
- [ ] Owner: install the plugin zip in Rider and try it against the server (no IDE UI in the agent sandbox).
- [ ] Rider plugin: open the YouTrack issue from a finding (needs the YouTrack base URL from the server), show triage history, re-highlight after edits shift lines.
- [ ] Rider plugin: automated UI tests (IntelliJ test framework needs a Rider solution host; consider testing against IntelliJ IDEA), publish to JetBrains Marketplace, sign the zip.
- [x] Server: `GET /api/projects/{id}/findings?path=` so the plugin can fetch findings for one file. `path` is an exact match and combines with the existing filters. Merged (PR 26).
- [x] VEX export (ADR 0013, `docs/vex.md`): `GET /api/projects/{id}/vex?format=cyclonedx|csaf` from triage state; optional VEX `justification` on triage; OSV aliases and fixed versions stored on findings (migration `VexFields`). CI validates both formats (CSAF validator lib incl. VEX profile tests, CycloneDX 1.6 schema). Merged (PR 12).
- [x] Rider plugin: VEX justification in the triage dialog. Optional, only for dependency findings, and only with false positive, won't fix or accepted risk. Sent on `POST /api/findings/{id}/triage`.
- [ ] VEX: OpenVEX output if a customer asks; per-release VEX once releases are tracked.
- [x] Accepted-risk expiry (`docs/server.md`): hourly job reopens expired accepted risks as `confirmed` (audited, actor `mrsecscan`), warns 14 days before, posts `accepted_risk.expiring`/`expired` to a webhook (Slack-compatible), queues YouTrack comment / reopened command for the next sync; `GET /api/accepted-risks`, `POST /api/accepted-risks/check`. Migration `RiskExpiry`. Merged (PR 13).
- [x] Notifications: SMTP email (MailKit 5.1.1, MIT), Microsoft Teams MessageCard format, per-project webhook (`PUT /api/projects/{id}/notifications`), and an optional daily digest of accepted-risk finding notifications. Every channel is off by default. Migration `Notifications`.
- [x] Cross-engine deduplication (ADR 0014): server groups SAST findings from different engines at the same path and line sharing a CWE; primary = most severe, then oldest. Lists, open counts and YouTrack use primaries; triage on a primary is copied to duplicates; late duplicates inherit the decision; Rider local scans hide server duplicates. Migration `Dedup`. Merged (PR 14).
- [ ] Dedup: line tolerance and CWE equivalence table if real projects need them; group in the Rider plugin's local-only mode; show "also reported by" in the Rider details pane.

## Next up (Step 4: portal and reporting)

- [x] Public vulnerability report portal (ADR 0015, `docs/portal.md`): Blazor static SSR pages in the server (report form, status check with tracking id + secret code, disclosure policy), `/.well-known/security.txt` (RFC 9116), honeypot, per-address rate limit, anti-forgery, strict CSP; reports API for the security team with audited status changes and notes; webhook on new reports. Migration `DisclosureReports`. Checked in Chromium with Playwright.
- [x] Reporting clock (ADR 0016, `docs/reporting-clock.md`, `src/MrSecScan.Server/Regulatory`): cases for actively exploited vulnerabilities and severe incidents (CRA Art. 14) and significant incidents (NIS2 Art. 23); deadlines computed from the became-aware time (24 h, 72 h, 14 days after fix / 1 month after notification); plain-text drafts per stage plus a user notice; submissions recorded with SRP reference and lateness; due-soon and overdue webhook alerts once per stage; case can start from a portal report. Migration `RegulatoryCases`.
- [ ] Reporting clock: suggest cases from KEV dependency findings and accepted "exploited" portal reports; staff UI; SRP API when ENISA offers one; intermediate reports on request (Art. 14(4)).
- [x] Staff sign-in (ADR 0017, `docs/staff-sign-in.md`): OIDC code flow + PKCE for people (cookie limited to `/staff`), three global roles (viewer, triager, admin) mapped from provider claims, API keys get a role (unset = admin), API policy GET=viewer / other=triager / YouTrack settings=admin. Staff pages: dashboard (cases, reports, open findings per project), report inbox with update form, reporting-clock cases with drafts, submissions and closing. Tests run the full code flow against an in-process fake provider (6 new tests; 231 pass locally).
- [x] Findings browser (`/staff/findings`, filters for project, severity, state and engine), triage on `/staff/findings/{id}` with the same rules and audit trail as the API, and a "Start reporting-clock case" button on a portal report. Tests sign in through the fake OIDC provider.
- [x] Per-project roles. Optional grants (viewer, triager, admin) for an OIDC user, group or API key. The effective role is the higher of the global role and a matching grant. Enforced on project-scoped API routes and staff pages. Admins manage grants at `/api/projects/{id}/grants` and `/staff/projects/{id}/access`. Migration `ProjectRoleGrants`. ADR 0020.
- [ ] Open and edit reporting-clock cases from the staff pages.
- [x] Compliance reports (`docs/compliance-reports.md`, `src/MrSecScan.Server/Reports`): time-to-fix metrics with per-severity fix targets (`MrSecScan:Reports:FixTargetDays`), NOTICE grouped by licence from the default-branch SBOM, evidence pack zip (SBOM, NOTICE, VEX both formats, SARIF, findings JSON/CSV, triage history CSV, metrics, reporting-clock cases, disclosure reports without reporter contact data, README, SHA-256 manifest). The manifest is signed with the CSAF OpenPGP key when one is configured. API and staff routes; staff project page. Ingestion now uses `TimeProvider` (testable times).
- [ ] Reports: scheduled per-release packs with retention; organisation-wide metrics and trends; licence compatibility and copyright extraction (ScanCode).
- [x] Signed CSAF provider publication (`provider-metadata.json`, directory index, SHA-256 hashes, OpenPGP signatures) linked from security.txt. The same configured key signs the evidence pack manifest. ADR 0023. Merged (PR 47).
- [ ] Portal: email reporters on status change; rate limit shared across replicas; link a report to a finding; turn an accepted report into a tracked finding / YouTrack issue.
- [x] Test project pins EF Core 10.0.15 transitively while the server uses 10.0.16 (MSB3277 warnings on a clean build); align the versions. The test project references EF Core 10.0.16. A clean rebuild on this branch resolved EF Core 10.0.16 and produced no MSB3277 warnings.

## Next up (Visual Studio extension, ADR 0018)

- [x] Licence exception recorded: Microsoft VS extensibility SDK allowed only in `plugins/visualstudio` (owner decision 2026-12-20; `docs/open-source-policy.md`, `policy/approved-components.yaml`).
- [x] `src/MrSecScan.VisualStudio.Core` (net8.0, Apache-2.0, no packages): SARIF reader, server client, triage rules, merge by fingerprint, fix guidance, scan command, safe path resolution, `.mrsecscan/visualstudio.json` settings, Error List mapping, findings-list filters, and repository-root lookup (`.mrsecscan`, then the `P4CONFIG` file, then `.git`, then the solution folder). 58 unit tests in `tests/MrSecScan.VisualStudio.Core.Tests` (part of the main solution and CI).
- [x] `plugins/visualstudio/MrSecScan.VisualStudio` (VisualStudio.Extensibility, `vs17_14`): Extensions | mrSecScan menu, tool window (Remote UI) with details, links, history and triage, Error List entries via the diagnostics API, local scan via the CLI (no shell), load SARIF, API key in Windows Credential Manager (fallback `MRSECSCAN_API_KEY`). Compiles on Linux with `-p:EnableWindowsTargeting=true`.
- [x] CI job `visual-studio-extension` (windows-2025, MSBuild) builds and checks the VSIX and uploads it; dependency-check scans the extension's lock file for vulnerabilities.
- [ ] Owner: install the VSIX in Visual Studio and try it against the server (no Visual Studio in the agent sandbox; the tool window and Error List have not been seen running yet).
- [ ] Re-place Error List entries after edits; refresh automatically when a solution opens.
- [x] VEX justification in the triage form. Optional, only for dependency findings, and only with false positive, won't fix or accepted risk. The tool window also filters the findings list by severity and engine.
- [ ] Open the YouTrack issue from a finding.
- [ ] Sign the VSIX and publish to the Visual Studio Marketplace.

## Later steps (summary)

- Step 3: triage workflow, VEX, YouTrack two-way sync, Rider plugin.
- Step 4: portal (incl. public disclosure intake), CRA/NIS2 reporting clock, reports and evidence packs.
See `docs/roadmap.md`.

## Known risks and gaps

- A global role still applies to every project. A grant can add or raise access on one project; it does not lower a global role. Expose only the public portal paths to the internet (docs/portal.md).
- C++ depth vs Coverity (inter-procedural analysis) — mitigated by Clang SA, CodeChecker CTU later.
- No open equivalent of Black Duck snippet knowledge base — ScanCode file-level detection only.
- F# security analysis is thin: FSharpLint covers defect and exception-handling rules, not taint-style injection. Opengrep has no F# language support.
- Security Code Scan maintenance status unverified.
- UK CS&R Bill not yet law; revisit matrix when enacted.
- OSV-Scanner exits 0 even if its licence (deps.dev) or vulnerability (osv.dev) lookups fail; `dependency-check` now fails the job when "Error running" appears in its output.
- Agent sandboxes may block api.osv.dev / api.deps.dev; rely on CI for those checks.

## Log

- **2026-12-21** — Per-language scanner images on `cursor/per-language-scanner-images-a80e`. The scanner Dockerfile now has targets for a base image (CLI, Opengrep, OSV-Scanner) and for C++, .NET, Java and Rust. The last stage remains the all-in-one image. Compose adds profile-gated services and image variables. Helm chart 0.5.0 records the chosen scanner image in a ConfigMap. The TeamCity meta-runner keeps a free-text image and adds a flavour label. The release workflow publishes, signs and SBOM-attests every scanner image. Local engine checks matched each image, and the C++ image scanned `fixtures/cpp` (17 findings). Local Release run: main tests 294 passed and 75 skipped (PostgreSQL, some engines and OSV-Scanner not available here); Visual Studio core tests 58 passed. Helm was not installed here; the chart lint stays in CI.

- **2026-12-21** — Release workflow on `cursor/release-workflow-f258`. A `v*` tag that matches `Directory.Build.props` builds the server and scanner images, pushes them to GHCR, signs each digest with cosign v3.1.7 keyless, attests a Syft 1.58.0 CycloneDX 1.6 SBOM, pins Compose and Helm release files by digest, and publishes corresponding source for Cppcheck, OpenJDK, Opengrep, SpotBugs and Find Security Bugs. Syft is Apache-2.0 (LICENSE in the v1.58.0 tarball, SHA-256 `8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8` checked 2026-12-21). ADR 0024. Chart version 0.4.0 adds `image.digest`. The workflow itself runs only on a tag; this change is covered by unit tests and the Helm lint job. Local Release run: main tests 289 passed and 75 skipped (PostgreSQL, engines and OSV-Scanner not available here); Visual Studio core tests 58 passed. Helm 3.19.0 linted the chart and rendered the digest image.

- **2026-12-20** — CSAF provider on `cursor/csaf-provider-afe5`. When the portal public URL is https, the server publishes `/.well-known/csaf/provider-metadata.json`, a directory index (`index.txt`, `changes.csv`, year folders) and one stable CSAF VEX document per project with a default-branch scan. With an OpenPGP key in `MrSecScan:Csaf`, documents and the evidence-pack `manifest.json` are signed, and the role is `csaf_trusted_provider`. The library is BouncyCastle.Cryptography 2.7.0 (MIT, nuspec and LICENSE.md checked 2026-12-20; OSV reported no known vulnerabilities). `security.txt` gains a `CSAF` line. CI validates the published document with the CSAF validator. ADR 0023. Local Release run with PostgreSQL: 357 passed and 5 skipped (clang-tidy, SpotBugs, PMD and the two OSV-Scanner fixture scans). The published document passed the CSAF validator (43 tests).

- **2026-12-20** — Offline OSV databases and KEV refresh on `cursor/offline-osv-afe5`. `mrsecscan download-db` writes `osv-scalibr/<ecosystem>/all.zip` and `kev.json`. `scan --offline-db` sets `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` and runs OSV-Scanner 2.8.0 with `--offline --no-resolve`, so the scan uses only that folder. Tests build a one-advisory NuGet database and check that the public Newtonsoft advisory is not reported. The server refreshes the CISA KEV catalogue (CC0, licence checked 2026-12-20) on a schedule, stores the CVE ids, and flags matching dependency findings. OSV ecosystem zips keep each upstream licence and are not redistributed by mrSecScan. ADR 0022. Local Release run with PostgreSQL and OSV-Scanner 2.8.0: 355 passed and 5 skipped (clang-tidy, SpotBugs, PMD and the two online OSV scans).

- **2026-12-20** — SBOM dependency graph on `cursor/sbom-graph-afe5`. The scan reads NuGet `packages.lock.json` and `Cargo.lock` directly, and runs Maven `dependency:tree` and Gradle `dependencies` (or the project wrapper) as separate processes. CycloneDX gets a `dependencies` section and SPDX gets `DEPENDS_ON`. Converting between the formats keeps the edges. The minimum-elements check reports the dependency relationship as present when a graph source was read. Maven is Apache-2.0 and Gradle is Apache-2.0, rechecked 2026-12-20. The scanner image includes Maven and not Gradle. Local Release run: 346 passed and 6 skipped (clang-tidy, SpotBugs, PMD, OSV-Scanner and the online schema check). Maven and Gradle graph tests ran against Maven 3.8.7 and Gradle 4.4.1.

- **2026-12-20** — Per-project role grants on `cursor/project-roles`. Optional grants give an OIDC user (`sub`), a group claim value, or an API key a viewer, triager or admin role on one project. The effective role is the higher of that grant and the caller's global role, so installs with no grants behave as before. Project-scoped API routes and staff pages check the effective role. Admins manage grants through the API and `/staff/projects/{id}/access`. Migration `ProjectRoleGrants`. ADR 0020. Local Release run with PostgreSQL: 336 passed and 6 skipped (clang-tidy, SpotBugs, PMD, OSV-Scanner and the online schema check).

- **2026-12-20** — Windows CLI CI on `cursor/windows-cli`: the `windows-cli` job failed because `PATHEXT` selected Strawberry Perl's cppcheck 2.14.0 at `C:\Strawberry\c\bin\cppcheck.exe`. That build answers `--version` and then exits with `Failed to load library configuration file 'std.cfg'`. The adapter now probes each cppcheck on `PATH` and uses the first one that can load `std.cfg`. The windows-2025 job installs the official Cppcheck 2.14.0 MSI and checks it against `tools/ci/cppcheck-2.14.0-windows.sha256` (`df27b2346d941d7c502b3a95b10ffb0dff9e06b6063f5c282452fadd8a78f54b`, downloaded from the GitHub release on 2026-12-20). Local Release run: 329 passed and 6 skipped (clang-tidy, SpotBugs, PMD, OSV-Scanner and the online schema check). The cppcheck fixture test passed against cppcheck 2.13.0.

- **2026-12-20** — Merged `main` into `cursor/windows-cli` after PR 41 landed. `STATUS.md` kept the Windows CLI notes and the public-repository security settings. The `windows-cli` job now runs on a pull request only when the `changes` job says core files changed, same as `build-test`.

- **2026-12-20** — Windows CLI on `cursor/windows-cli`. Finding paths are normalised to forward slashes before fingerprinting, including backslashes, drive letters and SARIF `file:` URIs, so a Windows scan and a Linux scan of the same file match. Engine lookup honours `PATHEXT`. CI job `windows-cli` runs on windows-2025: it builds the CLI and runs the tests that skip when PostgreSQL or a Linux-only engine is missing. The Roslyn fixture test still runs there, because `dotnet` is installed. The first windows-2025 run failed: clang-tidy treated the drive-letter colon as the diagnostic separator, SARIF URIs for paths outside the checkout were not valid URI references, engine lookup preferred a bare name over `PATHEXT`, and two tests compared Windows paths without normalising separators or case. clang-tidy on that runner also could not parse the MSVC headers (Clang 20 against an STL that wants Clang 22), so a scan with no compile database uses gcc's MinGW target when gcc is installed. Findings outside the scan root are dropped. The next windows-2025 run passed those checks. The cppcheck fixture then failed: cppcheck 2.14 on that runner exited 1 and reported nothing. Cppcheck writes command-line errors to stdout, and the adapter only read stderr. The adapter now passes paths relative to the scan root, reads the report from stderr or stdout, and puts the cppcheck error in the warning. Local Release run with cppcheck 2.13 installed: the cppcheck fixture test passed.
- **2026-12-20** — The `compose` job failed on main and on PR 42: inside the scanner image build, `mvn dependency:copy-dependencies` spent ~47 minutes resolving the `dependency:` plugin prefix from Maven Central metadata and then failed ("No plugin found for prefix 'dependency'"). The same step outside Docker passed at the same time. `tools/install-java-engines.sh` now names the plugin by full coordinates (maven-dependency-plugin 3.11.0), retries each download up to 3 times with a 10-minute limit, and the compose job has a 40-minute timeout.

- **2026-12-20** — Merged current `main` into `ci/trim-actions-usage` (PR 41) so the CI trim can land on PRs 32–40. `STATUS.md` was the only conflict: kept the public-repository security settings and the CI-trim log, and kept the later main log entries. Auto-merge kept the `changes` job, pull-request path filters and cancel-in-progress from this branch, plus cosign/Opengrep verification in `build.yml` and the Helm HPA checks in `deploy.yml` from main. Windows CLI work is not on main yet.

- **2026-12-20** — Repository made public by the owner. CI trimmed: a `changes` job in `build.yml` runs `build-test`, `rider-plugin` and `visual-studio-extension` on a pull request only when their files change (pushes to main still run everything); `deploy.yml` and `dependency-check.yml` use pull-request path filters; new pushes cancel a PR's older runs. Docs-only PRs now run no build.

- **2026-12-20** — IDE repository root on `cursor/ide-workspace-root`. Rider and Visual Studio walk up from the project or solution folder and take the nearest folder that contains `.mrsecscan`, then a file named by the `P4CONFIG` environment variable, then `.git`, then that project or solution folder. The lookup lives in `plugins/rider/core` and `src/MrSecScan.VisualStudio.Core`, with unit tests. Visual Studio core tests: 58 passed. Rider core tests: 33 passed. The Rider plugin and the Visual Studio extension compiled. The Perforce P4CONFIG page (file name, parents searched, unused when unset) was checked on 2026-12-20.

- **2026-12-20** — Shelved changelists on `cursor/p4-shelves`. A TeamCity personal build can set `mrsecscan.shelvedChangelist`. The step uploads the scan as `shelf/<CL>`. That upload stores the scan, reports findings the project does not already have open or triaged, and does not create, fix or reopen findings. Each finding stores the commit or changelist that introduced it and the one that fixed it (migration `FindingChangelists`). The API, evidence pack, staff finding page and both IDE details show both values. TeamCity personal-build and shelve pages were checked on 2026-12-20. No Perforce or TeamCity server is available here. Local Release run with PostgreSQL: main tests 320 passed and 7 skipped (engines not installed here); Visual Studio core tests 52 passed; Rider core tests 28 passed. The Rider plugin and the Visual Studio extension compiled.

- **2026-12-20** — Staff form models on `cursor/p4-branch-gate`. CI on PR 38 failed once because `GET /staff/findings/{id}` returned 500: `EditForm` threw when the triage model was still null. The finding, report and case pages, and the public report and status forms, now create the form model before the page finishes loading and keep a non-null model for `EditForm`. A staff test requests the triage page eight times and expects 200 each time. See `docs/staff-sign-in.md`. Local Release run with PostgreSQL: main tests 313 passed and 7 skipped (engines not installed here); Visual Studio core tests 52 passed.

- **2026-12-20** — Perforce branch gate on `cursor/p4-branch-gate`. The TeamCity meta-runner sends `mrsecscan.branch`, defaulting to `%teamcity.build.branch%`, so a classic depot build can set `//depot/Product/MAIN`. The commit is `%build.vcs.number%`, the changelist. The server stores depot paths up to 1024 characters and treats a trailing `/` or `/...` as the same default branch. `upload --fail-on-new` fails only when the upload creates new findings at or above the severity, and with `--teamcity` prints a build problem. JetBrains Perforce and predefined-parameter pages were checked on 2026-12-20. No Perforce or TeamCity server is available here. Local run with PostgreSQL: main tests 313 passed and 7 skipped (engines not installed here).

- **2026-12-20** — Helm autoscaler and values schema on `cursor/helm-schema`. The chart can render a HorizontalPodAutoscaler; it stays off unless `autoscaling.enabled` is set. When it is on, the Deployment leaves the replica count to the autoscaler. `values.schema.json` covers every value in `values.yaml` and rejects unknown keys and wrong types. Local `helm lint` and `helm template` passed with Helm 3.19.0, including the autoscaler on, `replicaCount=many` rejected, and an unknown value rejected. The kind install stays in CI.

- **2026-12-20** — JWT and log-injection rules on `cursor/rules-jwt-logging`. Added six Apache-2.0 Opengrep rules: weak JWT validation (CWE-347) and log injection (CWE-117) for C#, Java and Rust. `opengrep test rules/opengrep` passed 40/40. CI and the scanner Dockerfile install cosign v3.1.7 (SHA-256 pinned) and run `tools/ci/verify-opengrep.sh` next to the existing Opengrep SHA-256 pin. Local cosign verification of `opengrep_linux_x86` v2.2.0 succeeded; a modified binary was rejected. Docker was not available here, so the scanner image build runs in CI.

- **2026-12-20** — Staff findings on `cursor/staff-findings`. Viewers browse findings at `/staff/findings` filtered by project, severity, state and engine. A triager triages from the finding page through `TriageService`, the same validation, duplicate copy and audit trail as `POST /api/findings/{id}/triage`. A triager starts a reporting-clock case from a portal report through `RegulatoryCaseService.CreateAsync`, which the API now uses too. The dashboard now shows the open-findings table when projects exist. Local run with PostgreSQL: main tests 293 passed and 7 skipped (engines not installed here).

- **2026-12-20** — Notifications on `cursor/notifications`. SMTP email uses MailKit 5.1.1 (MIT, checked on nuget.org). The global webhook can post Slack JSON or a Teams MessageCard. A project can set its own webhook for finding notifications. With the digest on, accepted-risk warnings and expiries are queued and sent once a day; reporting-clock and portal alerts stay immediate. Channels stay off until configured. Helm chart 0.2.1 and Compose pass the new settings. Local run with PostgreSQL: main tests 291 passed and 7 skipped (engines not installed here).

- **2026-12-20** — Upload robustness on `cursor/upload-robustness`. `POST /api/scans` creates a missing project and, if a concurrent upload wins the unique index on the project name, reads that project and continues. `GET /api/projects/{id}/scans` accepts `skip` and `take` (default 100, maximum 500). A test runs eight uploads in parallel for a new project. Local run with PostgreSQL: main tests 288 passed and 7 skipped (engines not installed here).

- **2026-12-20** — SBOM component tables on `cursor/sbom-tables`. Each default-branch upload that includes an SBOM replaces that project's rows in `SbomComponents` (migration `SbomComponents`). `GET /api/components?purl=` lists the projects that use a matching component; the query accepts a package URL prefix, an exact version, and a version range. Staff can run the same search at `/staff/components`. Start-up fills the table from default-branch SBOMs uploaded before the migration. The step 2 cross-engine deduplication line is ticked because that work landed in PR 14. Local run with PostgreSQL: main tests 286 passed and 7 skipped (engines not installed here).

- **2026-12-20** — IDE triage on `cursor/ide-triage`. The Rider plugin and the Visual Studio extension can attach an optional VEX justification when triaging a dependency finding as false positive, won't fix or accepted risk, and post it to `POST /api/findings/{id}/triage`. Both findings lists filter by severity and by engine. No new proprietary dependency; the Visual Studio SDK stays only in `plugins/visualstudio` (ADR 0018). Local: Rider core tests 28 passed and `buildPlugin` succeeded with JDK 25; Visual Studio core tests 52 passed; the extension compiled on Linux with `-p:EnableWindowsTargeting=true`.

- **2026-12-20** — Engine hardening on `cursor/engine-hardening`. The Roslyn adapter now reads compiler SARIF through `SarifImporter`. A scan of `fixtures/csharp` produced the same 9 findings as before the refactor (rule, path, line, column, level and message). CI and the scanner Dockerfile check the Opengrep v2.2.0 Linux x86 binary against a pinned SHA-256 and fail on mismatch. Local run with PostgreSQL: main tests 265 passed and 7 skipped (some engines not installed here); Visual Studio core tests 43 passed. Cosign verification stays on the backlog.

- **2026-12-20** — SPDX 2.3 export on `cursor/spdx`. The CLI `--sbom-format spdx` option writes SPDX 2.3 JSON next to the default CycloneDX SBOM. The server stores CycloneDX, converts `?format=spdx` on download, and converts an SPDX upload to CycloneDX so NOTICE and evidence packs keep working. Tests validate writer output and the converted download against the official SPDX 2.3 JSON schema (CC-BY-3.0, vendored unmodified). Local run with PostgreSQL: main tests 264 passed and 7 skipped (engines not installed here); Visual Studio core tests 43 passed. SPDX 3.0 stays on the backlog.

- **2026-12-20** — API keys on `cursor/api-keys`. Admins can create, list and revoke database API keys. Only the SHA-256 hash is stored, and the plaintext is returned once. Configuration keys still authenticate. Local tests for roles, revocation, hash-only storage, staff roles and the existing server API: 18 passed.

- **2026-12-20** — OpenAPI on `cursor/openapi`. The server serves `GET /openapi/v1.json` from the built-in .NET 10 OpenAPI support. The document includes only `/api` routes and declares `X-Api-Key` as an API-key header scheme. Microsoft.AspNetCore.OpenApi 10.0.16 and Microsoft.OpenApi 2.13.1 are MIT (NuGet licence expression checked 2026-12-20) and registered in `policy/approved-components.yaml`. Local `ServerApiTests`: 10 passed, including the new document test.

- **2026-12-20** — Server tidy on `cursor/server-tidy`. A clean rebuild confirmed the test project already resolves EF Core 10.0.16 and emits no MSB3277 warnings; the 10.0.15 text left in the lock files is Npgsql's minimum version range, not the resolved package. `GET /api/projects/{id}/findings` accepts an optional `path` query value and returns findings whose stored path matches exactly. Local `ServerApiTests`: 9 passed, including the new path filter test.

- **2026-12-20** — Helm hardening on `cursor/helm-hardening`. The server pods keep a non-root user, a read-only root filesystem and dropped capabilities, now with uid 1654 set explicitly. The chart adds NetworkPolicies (server ingress on 8080; egress DNS, PostgreSQL and HTTPS), a PodDisruptionBudget, resource defaults including the development PostgreSQL pod, configurable probes, and an optional ServiceMonitor that stays off because the server has no metrics endpoint yet. `helm lint` and `helm template` passed locally with Helm 3.19.0. The kind install runs in CI.

- **2026-12-20** — xUnit v3 on `cursor/xunit-v3`. Both test projects moved from xUnit 2.9.3 to xUnit v3 4.0.4 (`xunit.v3.mtp-off`, so `dotnet test` and the CI TRX logger stay on VSTest). Custom skip attributes now pass source location to the base attribute. `IAsyncLifetime` methods return `ValueTask`. The xUnit v3 analyzers required test cancellation tokens on calls that accept them. The test project now pins EF Core 10.0.16 to match the server; without that, server tests failed to load the assembly. The xunit.abstractions licence override is gone. Local run with PostgreSQL: Visual Studio core tests 43 passed; main tests 255 passed and 7 skipped because clang-tidy, cppcheck, SpotBugs, PMD and OSV-Scanner are not installed here. Skip checks passed for a missing tool and for a missing PostgreSQL connection string.

- **2026-12-20** — Schema tests on `cursor/schema-tests`. Vendored the official SARIF 2.1.0 Errata 01, CycloneDX 1.6 and CSAF 2.0 JSON schemas under `tests/schemas`, with licence notes. Tests validate writer output, fixture SARIF, and the dependency SBOM when OSV-Scanner is installed. JsonSchema.Net 8.0.5 (MIT) is the validator; later NuGet packages declare a maintenance-fee agreement. Empty CSAF VEX no longer includes `vulnerabilities: []`, which failed the schema `minItems` rule. Local schema tests: 9 passed, SBOM fixture skipped because OSV-Scanner is not installed here.

- **2026-12-20** — More Opengrep rules on `cursor/more-rules`. Added 14 Apache-2.0 rules (C# 4, Java 5, C++ 5) for deserialization, XXE, path traversal, weak crypto, hard-coded secrets and SSRF. `opengrep test rules/opengrep` passed 34/34. Existing fixtures now expect the new weak-crypto, Java deserialization and Java path-traversal detections. Weak JWT validation and log injection stay on the backlog. Semgrep Registry rules were not copied.

- **2026-12-20** — F# SAST on `cursor/fsharp-scanning`. FSharpLint 0.27.2 (MIT) runs as a separate process; MSBuild warnings are mapped to SARIF. Style rules are dropped. `noPartialFunctions` is enabled in the shipped config (derived from FSharpLint's MIT default). Fixture plants empty `failwith`, extra `failwith`/`raise` arguments, `raise ex` instead of `reraise()`, `List.head`, and `Async.RunSynchronously`. F# Analyzers SDK not adopted (framework only). Opengrep has no F# parser.

- **2026-12-20** — Visual Studio extension (ADR 0018), the one allowed proprietary SDK. The VisualStudio.Extensibility SDK restores and compiles on Linux (`-p:EnableWindowsTargeting=true`); only VSIX packaging needs Windows, so CI builds the VSIX on windows-2025 with MSBuild. Gotchas: a project reference from the `vs17_14` project to a plain net8.0 project needs `SetTargetFramework="TargetFramework=net8.0"`; the SDK bans `SemaphoreSlim` (RS0030) and marks the Output window API preview (`VSEXTPREVIEW_OUTPUTWINDOW`); the SDK pulls MessagePack 2.5.198 (12 OSV advisories), so the project pins 2.5.307 (the host supplies MessagePack at run time; it is not in the VSIX). The VSIX includes three Microsoft assemblies under the Add-ons and Extensions terms (see ADR 0018 consequences). Not run inside Visual Studio yet.

- **2026-12-20** — PR 18 (compliance reports) merged; the four-step plan is complete.
- **2026-12-20** — Rust SAST on `cursor/rust-scanning`. Clippy adapter maps security lints (`mem_forget`, `unwrap_used`, `indexing_slicing`, transmute/uninit/dangling-pointer family) from Cargo JSON; default Clippy style lints are dropped. Four Opengrep Rust rules (rule tests 20/20), fixture with Clippy + Opengrep expected findings, OSV-Scanner Cargo.lock check recorded above. 21 relevant tests passing locally (Clippy unit + fixture, Opengrep rust fixture, Cargo.lock SCA). cargo-geiger not adopted.

- **2026-12-20** — Compliance reports: metrics, NOTICE, evidence pack. `ScanIngestionService` takes a `TimeProvider` so tests can move time between uploads. 6 new tests (plus staff download checks); 236 pass locally.

- **2026-12-20** — Staff sign-in (ADR 0017). Added Microsoft.AspNetCore.Authentication.OpenIdConnect 10.0.16 (MIT); pinned Microsoft.Bcl.Cryptography 10.0.16 because IdentityModel 8.19.2 pulls the vulnerable 10.0.2 (NU1903 breaks the build). Refactored report and case logic into `ReportService`/`RegulatoryCaseService` so API and pages share it. Helm chart changes (apiKeys.roles, oidc) not linted locally: helm download is blocked in the sandbox; CI lints and installs the chart.

- **2026-12-20** — CRA/NIS2 reporting clock (ADR 0016). Deadlines checked against the Commission's CRA reporting page and the ENISA SRP FAQ (SRP live since 2026-09-11; web form only, no API; its 72 h counter currently starts 48 h after the early warning, so mrSecScan counts from awareness). 7 new tests.

- **2026-12-19** — Step 4 started (owner chose Blazor). Public report portal and security.txt, ADR 0015. Gotchas: with `[SupplyParameterFromForm]` on a nullable `Input` plus a `Form => Input!` accessor, the field names come from the accessor, so set `Name = "Form"` on the attribute; `[EmailAddress]` rejects the empty string a browser posts for an empty optional field, so use `[RegularExpression]` (which allows empty). 6 new tests post real forms with the anti-forgery token through `WebApplicationFactory`; 218 tests pass locally (1 skipped: OSV only in CI). The server csproj sets `RequiresAspNetWebAssets=false`: the implicit `Microsoft.AspNetCore.App.Internal.Assets` package (blazor.web.js, not used by static SSR) has a version tied to the SDK's runtime patch, so locked restore failed with NU1004 in CI (other SDK patch) and in the Dockerfile (restore before .razor files are copied). Turn it back on only if a page needs interactive rendering, and then pin the SDK with global.json.

- **2026-12-19** — Cross-engine dedup (ADR 0014). Measured on fixtures: 9 same-problem pairs (C++ 4, C# 2, Java 3); two C++ same-line pairs have different CWEs and stay separate. Step 3 items all done.

- **2026-12-19** — Accepted-risk expiry job, webhook notifications and queued YouTrack notes. Tests use a movable `TimeProvider` (`TestClock`) and fake webhook/YouTrack handlers. Local PostgreSQL in the agent sandbox stops now and then: `sudo service postgresql start`.

- **2026-12-19** — VEX export (CycloneDX 1.6 and CSAF 2.0 `csaf_vex`) from triage state, ADR 0013. Both formats validated locally with the CI validators (CSAF: 43 tests incl. 6.1.27.x, all pass; CycloneDX strict schema: valid). Publisher name/namespace must be configured before sharing CSAF documents.

- **2026-12-19** — Rider plugin (ADR 0012). Front-end IntelliJ Platform plugin in Kotlin, built against Rider 2026.2.5 (the 2026.2+ platform needs JDK 25 to build; install `openjdk-25-jdk-headless` via apt). The owner allowed JetBrains and Gradle download hosts in the agent environment; the Plugin Verifier still needs plugins.jetbrains.com, so it runs in CI only. Platform UI tests were dropped for now because the IntelliJ test framework needs a Rider solution host when the target is Rider.

- **2026-12-19** — Step 3 started: YouTrack two-way sync (server). New columns via migration `YouTrackSync`. 10 new tests against an in-memory YouTrack API.

- **2026-12-19** — Opengrep engine + own rule pack (ADR 0010). github.com release downloads are blocked in the agent sandbox even with the host allowed (GitHub access is limited to attached repos), so rules were developed against the Semgrep CE engine from PyPI (same rule syntax) via a local shim; CI installs real Opengrep v2.2.0 and runs `opengrep test`. Tip for agents: set SEMGREP_ENABLE_VERSION_CHECK=0 and --metrics=off when using that shim.

- **2026-12-19** — TeamCity integration via service messages + meta-runner + Kotlin DSL example; ADR 0009. Verified the meta-runner script in the scanner image on the C++ fixture (15 inspections, build problem, exit 1). 165 tests passing locally (+1 online in CI). Native plugin deferred pending TeamCity Open API licence check.

- **2026-12-19** — Deployment: server and scanner images, Docker Compose, Helm chart, deploy CI workflow (image build, Compose end-to-end, kind install). Verified locally with Docker: all 6 engines run in the scanner image (C++ fixture 15 findings, C# 9, Java scanned), Compose upload works, `helm lint`/`template` pass. A local kind install was not possible in the agent sandbox; CI covers it. Sandbox note: start Docker with `sudo dockerd &`; builds need `--network=host --build-arg HTTPS_PROXY=$HTTPS_PROXY --secret id=extra_ca,src=$HOME/.ccr/ca-bundle.crt`.

- **2026-12-19** — Server first slice: ASP.NET Core API + PostgreSQL (EF Core 10.0.16, Npgsql 10.0.4; NuGet's latest are 11.x for net11, so pin 10.x), migrations, upload/findings/triage endpoints, API-key auth, CLI `upload` command, 8 PostgreSQL integration tests (skipped unless `MRSECSCAN_TEST_POSTGRES` is set); 146 tests passing locally (+1 online test in CI) + CI postgres service and server smoke test. ADR 0007. Generated migrations are excluded from analyzers via `Data/Migrations/.editorconfig`.

- **2026-12-19** — Default licence policy ignores Maven `provided` scope (CI showed jakarta.servlet-api flagged for review although the runtime supplies it).
- **2026-12-19** — Licence policy engine: SPDX parser, YAML policy with overrides, evaluator wired into scanner after inventory; OSV-Scanner now called with `--licenses`. YamlDotNet 18.1.1 (MIT) added. 123 tests passing locally (+1 online test in CI).
- **2026-12-19** — SBOM and SCA: OSV-Scanner adapter, CycloneDX 1.6 SBOM with vulnerabilities, minimum-elements check, KEV flag, `--sbom`/`--kev`/`--strict` CLI options, dependency fixtures. 88 tests passing locally (1 online test skipped locally, runs in CI). Version set to 0.1.0. ADR 0006.
- **2026-12-19** — Java scanning: SpotBugs + Find Security Bugs and PMD adapters, shared SARIF importer, Java fixture (14/14 detected), CI installs engines and sets `MRSECSCAN_REQUIRE_ALL_ENGINES=1` so missing engines fail tests. 72 tests passing. Maven `target/` now ignored by source discovery.
- **2026-12-19** — C# scanning: Roslyn security analyzers adapter (builds with `AnalysisModeSecurity=All`, injects a targets file to collect per-project SARIF error logs). 58 tests passing. ADR 0005 defers Security Code Scan (no release since 2022).
- **2026-12-19** — Licence check on PR 1 flagged xunit.abstractions 2.0.3 as non-standard (old licenseUrl). Verified Apache-2.0; added documented override in `osv-scanner.toml`.
- **2026-12-19** — Step 2 first slice: .NET 10 solution, core model, fingerprinting v1, SARIF writer, clang-tidy + Cppcheck adapters, CLI, C++ fixture; 45 tests passing locally (clang-tidy 18.1.3, Cppcheck 2.13.0). Branch `step2/core-and-cpp`.
- **2026-12-19** — Owner confirmed Apache 2.0 (ADR 0002) and .NET 10 + Kotlin stack (ADR 0004); both ADRs now Accepted.
- **2026-12-19** — Fixed CI: osv-scanner `--licenses` accepts plain SPDX IDs only, so `Apache-2.0 WITH LLVM-exception` removed from allowlist; actions bumped to Node 24 versions; Go 1.27 (osv-scanner 2.8.0 needs >= 1.27.3).
- **2026-12-19** — Step 1 delivered: repo, docs, policy, CI check, handoff files. Verified OSV-Scanner 2.8.0 flags (`--licenses`, `--allow-no-lockfiles`) locally. Legislation dates checked against public sources (see matrix).
