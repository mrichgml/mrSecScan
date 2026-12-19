# Project status

**Single source of truth for what is done and what is next.** Every agent or human who changes the project updates this file in the same commit. Newest log entries at the top.

Last updated: 2026-12-19 by Claude (Opus 5.5), project thread "Build SAST, SBOM and licence scanning toolset".

## Current phase

**Step 1 of 4: Foundation and compliance map** — complete, licence and stack confirmed by owner.
Next: **Step 2: Core scanning service** (not started; owner go-ahead needed).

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

1. Blazor vs TypeScript SPA for the portal (ADR 0004 open question; decide before step 4).

## Owner actions pending

- Private vulnerability reporting: owner approved turning it on (2026-12-19), but agents cannot change this setting via the API proxy, and GitHub only offers it on **public** repos. Enable it in Settings → Security when the repo is made public. Until then SECURITY.md's reporting route does not work.

## Next up (Step 2: Core scanning service)

Order matters; C++ first because it has the biggest gap to Coverity.

- [ ] Solution skeleton: `src/MrSecScan.Cli`, `src/MrSecScan.Core`, `src/MrSecScan.Server`, `tests/` (.NET 10); build + test workflow.
- [ ] Engine adapter interface + SARIF validation tests.
- [ ] Fixture projects with known issues: `fixtures/cpp`, `fixtures/csharp`, `fixtures/java` (later rust, fsharp).
- [ ] C++ adapters: clang-tidy / Clang Static Analyzer, Cppcheck.
- [ ] C# adapters: Roslyn analyzers, Security Code Scan (check maintenance first).
- [ ] Java adapters: SpotBugs + FindSecBugs, PMD.
- [ ] Opengrep adapter + initial rule set (hard-coded credentials, injection).
- [ ] SBOM generation (Syft / CycloneDX tools) and SBOM minimum-elements validator.
- [ ] Vulnerability matching (Grype + OSV-Scanner) with dedup.
- [ ] Licence policy engine reading `policy/licence-policy.yaml` format.
- [ ] Fingerprinting implementation per `docs/data-model.md`.
- [ ] Server API + PostgreSQL schema; upload endpoint.
- [ ] Docker Compose + Helm chart.
- [ ] TeamCity build runner + quality gate.

## Later steps (summary)

- Step 3: triage workflow, VEX, YouTrack two-way sync, Rider plugin.
- Step 4: portal (incl. public disclosure intake), CRA/NIS2 reporting clock, reports and evidence packs.
See `docs/roadmap.md`.

## Known risks and gaps

- C++ depth vs Coverity (inter-procedural analysis) — mitigated by Clang SA, CodeChecker CTU later.
- No open equivalent of Black Duck snippet knowledge base — ScanCode file-level detection only.
- F# security analysis is thin.
- Security Code Scan maintenance status unverified.
- UK CS&R Bill not yet law; revisit matrix when enacted.

## Log

- **2026-12-19** — Owner confirmed Apache 2.0 (ADR 0002) and .NET 10 + Kotlin stack (ADR 0004); both ADRs now Accepted.
- **2026-12-19** — Fixed CI: osv-scanner `--licenses` accepts plain SPDX IDs only, so `Apache-2.0 WITH LLVM-exception` removed from allowlist; actions bumped to Node 24 versions; Go 1.27 (osv-scanner 2.8.0 needs >= 1.27.3).
- **2026-12-19** — Step 1 delivered: repo, docs, policy, CI check, handoff files. Verified OSV-Scanner 2.8.0 flags (`--licenses`, `--allow-no-lockfiles`) locally. Legislation dates checked against public sources (see matrix).
