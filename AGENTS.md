# Guide for AI agents (and humans)

Read this first, then [STATUS.md](STATUS.md).

## The project in one paragraph

mrSecScan is an open source (Apache 2.0) toolset for SAST, SBOM and licence scanning that orchestrates existing open source engines, normalises results to SARIF/CycloneDX, tracks and triages findings, integrates with Rider, TeamCity and YouTrack, offers a vulnerability disclosure portal, and produces compliance evidence for the EU CRA, NIS2, UK PSTI and related rules. It runs in cloud or on-premise.

## Where things are

| Path | What |
|---|---|
| `STATUS.md` | What is done, what is next, open decisions, log. **Update it with every change.** |
| `docs/architecture.md` | Components, flows, deployment |
| `docs/engines.md` | Engine candidates per language, licences, gaps |
| `docs/data-model.md`, `schemas/` | Finding model, fingerprints, triage states |
| `tests/schemas/` | Official SARIF, CycloneDX, SPDX 2.3 and CSAF JSON schemas used by the tests, with licence notes |
| `docs/sbom.md` | CycloneDX storage, SPDX 2.3 export, and the dependency graph (CLI `--sbom-format`, server `?format=spdx`) |
| `fixtures/sbom-graph` | NuGet, Cargo, Maven and Gradle fixtures for the SBOM dependency graph |
| `tests/MrSecScan.Tests`, `tests/MrSecScan.VisualStudio.Core.Tests` | xUnit v3 test projects (`xunit.v3.mtp-off`, so `dotnet test` stays on VSTest). `[RequiresPostgresFact]`, `[RequiresToolFact]` and `[RequiresOnlineFact]` skip when the dependency is missing |
| `docs/compliance/requirements-matrix.md` | Legal requirements → features → roadmap step |
| `docs/roadmap.md` | The four steps |
| `docs/adr/` | Decisions; add a new ADR rather than editing an accepted one |
| `docs/open-source-policy.md`, `policy/` | Licence rules, allowlist, component register |
| `docs/server.md`, `src/MrSecScan.Server` | Server API, PostgreSQL schema (EF Core migrations), triage rules |
| `docs/deployment.md`, `deploy/` | Dockerfiles (server, all-in-one scanner, and scanner targets base/cpp/dotnet/java/rust), Docker Compose, Helm chart, air-gapped offline OSV database and KEV refresh |
| `docs/release.md`, `.github/workflows/release.yml` | GHCR images, cosign signatures, image SBOMs, digest pins, GPL/LGPL source offer |
| `docs/teamcity.md`, `deploy/teamcity`, `Core/Reporting/TeamCityMessages.cs` | TeamCity meta-runner, Kotlin DSL example, service messages |
| `docs/perforce.md` | Classic Perforce depots with TeamCity: depot path as the branch, changelist as the commit |
| `docs/youtrack.md`, `src/MrSecScan.Server/Integrations/YouTrack` | YouTrack two-way sync (client, sync service, background worker) |
| `docs/vex.md`, `src/MrSecScan.Server/Vex`, `tools/ci/vex-validator` | VEX export (CycloneDX, CSAF), CSAF provider directory, and CI validators |
| `docs/rider.md`, `plugins/rider` | Rider plugin (Kotlin, Gradle); `plugins/rider/core` has the IDE-free code and its unit tests |
| `docs/visual-studio.md`, `plugins/visualstudio`, `src/MrSecScan.VisualStudio.Core` | Visual Studio extension (VisualStudio.Extensibility, C#); the IDE-free logic and its tests are in `src/MrSecScan.VisualStudio.Core` and `tests/MrSecScan.VisualStudio.Core.Tests`. Uses the one allowed proprietary SDK (ADR 0018); keep that SDK out of every other project |
| `docs/portal.md`, `src/MrSecScan.Server/Portal`, `src/MrSecScan.Server/Disclosure` | Public portal (Blazor static SSR), vulnerability report intake, security.txt, reports API |
| `docs/reporting-clock.md`, `src/MrSecScan.Server/Regulatory` | CRA Art. 14 / NIS2 Art. 23 reporting clock: cases, deadlines (`ReportingClock`), drafts, alert job |
| `docs/staff-sign-in.md`, `src/MrSecScan.Server/Auth`, `src/MrSecScan.Server/Portal/Staff` | OIDC sign-in, roles and policies, API key roles, staff pages (dashboard, report inbox, reporting clock) |
| `docs/compliance-reports.md`, `src/MrSecScan.Server/Reports` | Metrics (time to fix), NOTICE from the SBOM, evidence pack zip |
| `rules/opengrep` | mrSecScan's own Opengrep rules (Apache-2.0) with rule tests; see its README |
| `src/MrSecScan.Engines.Rust`, `fixtures/rust` | Clippy adapter (security-relevant lints → SARIF) and the Rust fixture with `Cargo.lock` |
| `src/MrSecScan.Engines.FSharp`, `fixtures/fsharp` | FSharpLint adapter (defect rules → SARIF) and the F# fixture |

## CI

Pull requests only run the jobs their files need (see the `changes` job in `.github/workflows/build.yml` and the `paths` lists in `deploy.yml` and `dependency-check.yml`). When you add a new top-level folder or a new kind of dependency file, add it to those filters. Pushes to `main` run everything.

## Rules

1. **Keep the record.** Before you finish any piece of work, update `STATUS.md`: tick what you did, add new tasks you discovered, add a dated log line, update "Last updated". The owner relies on this to hand work between agents.
2. **Open source only.** No proprietary libraries, rule packs or data. The single exception is Microsoft's Visual Studio SDK, and only in `plugins/visualstudio` (ADR 0018). Check `docs/open-source-policy.md` before adding any dependency, and register it in `policy/approved-components.yaml`.
3. **Copyleft engines stay out of process.** GPL/LGPL tools are invoked as separate processes or containers only.
4. **Standard formats.** SARIF in, CycloneDX/SPDX for SBOMs, VEX/CSAF for advisories.
5. **Pin everything.** Engine images and CI actions by version or digest.
6. **Verify, don't assume.** Legislation, engine licences and tool versions change; check current sources and record what you checked.
7. **Don't overturn decisions silently.** If you disagree with an ADR, write a new ADR proposing the change and list it under "Decisions waiting for the owner".
8. **Small, reviewable pull requests** with DCO sign-off (`git commit -s`).

## Starting a session

1. Read STATUS.md "Next up" and "Decisions waiting for the owner".
2. Pick the first unticked task unless the owner says otherwise.
3. Work on a branch, open a PR, update STATUS.md in the same PR.
