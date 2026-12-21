# Architecture

Status: **draft for review** (step 1). Stack and licence confirmed in ADRs 0002 and 0004.

## Principles

1. **Orchestrate, don't reinvent.** Analysis is done by proven open source engines. mrSecScan's value is normalising their results, tracking issues over time, policy, workflow and reporting. See [ADR 0001](adr/0001-orchestrate-open-source-engines.md).
2. **Open source only.** Every shipped dependency, rule pack and data set must be under an OSI-approved licence or an open data licence. See [open-source-policy.md](open-source-policy.md).
3. **Standard formats at every boundary.** SARIF 2.1.0 for findings, CycloneDX 1.6 (primary) and SPDX 2.3 for SBOMs, OpenVEX/CycloneDX VEX and CSAF 2.0 for exploitability statements and advisories. SPDX 3.0 export is still open. See [ADR 0003](adr/0003-standard-formats.md) and [sbom.md](sbom.md).
4. **Same software in cloud and on-premise.** Containers only, no cloud-only services; optional air-gapped mode.
5. **The scanner runs where the code is.** Source code never has to leave the build agent or developer machine; only results are uploaded.

## Components

```
 Developer (Rider)        TeamCity agent             Reporters (public)
   │  Rider plugin          │  mrsecscan CLI             │  browser
   │                        │  + engine containers       │
   ▼                        ▼                            ▼
 ┌──────────────────────────────────────────────────────────────────┐
 │                       mrSecScan server (API)                      │
 │  ingestion · fingerprinting/dedup · policy engine · triage        │
 │  SBOM store · vuln matching · licence evaluation · reporting      │
 └───────┬───────────────┬───────────────┬──────────────┬───────────┘
         │               │               │              │
   PostgreSQL      object storage    intel sync      integrations
   (findings,      (SARIF, SBOM,     worker (OSV,    (YouTrack REST
    projects)       reports)         NVD, GHSA,       + webhooks,
                                     KEV, EPSS)       TeamCity, OIDC)
```

| Component | Responsibility | Tech  |
|---|---|---|
| `mrsecscan` CLI | Detects languages and build systems, runs engines (as containers or local tools), produces SARIF + CycloneDX, uploads to the server or writes files | .NET 10, single-file binary |
| Engine adapters | One adapter per engine: invoke, map severity/CWE, emit SARIF | .NET plugins |
| Server / API | REST API, ingestion, finding identity, policy, triage, audit log | ASP.NET Core on .NET 10 |
| Intel sync worker | Mirrors OSV, NVD, GitHub Advisories, CISA KEV, EPSS, SPDX licence list; builds offline bundles | .NET worker service |
| Web portal | Internal UI (projects, findings, SBOMs, reports) and public vulnerability disclosure form | ASP.NET Core + Blazor |
| Rider plugin | Shows server findings inline, triage actions, fix guidance, local scan trigger | IntelliJ Platform (Kotlin) front end only (ADR 0012) |
| Visual Studio extension | Same as the Rider plugin, findings in the Error List and a tool window | VisualStudio.Extensibility (C#), shared logic in `MrSecScan.VisualStudio.Core` (ADR 0018) |
| TeamCity plugin | Build runner + build feature: run CLI, publish reports tab, quality gate, link to server | TeamCity plugin SDK (Kotlin) |
| YouTrack integration | Create/update issues from findings, sync state both ways, deduplicate | YouTrack REST API + webhooks, server-side |
| Reporting | HTML/PDF/CSV reports, SBOM/VEX/CSAF exports, compliance evidence packs | Server module |

## Key flows

**Scan in CI.** TeamCity runs the CLI → engines produce raw output → adapters convert to SARIF and the CLI builds the SBOM → upload → server fingerprints findings, matches SBOM components to vulnerabilities, evaluates licences → policy verdict returned to TeamCity (pass/fail) → new issues optionally pushed to YouTrack.

**Fix in the IDE.** Rider plugin pulls findings for the open solution and branch → developer opens a finding, reads guidance, fixes → next scan marks the finding *fixed* automatically via its fingerprint.

**Triage.** States: `new → confirmed | false_positive | accepted_risk | wont_fix → fixed`. Every change is audited (who, when, why). For dependency vulnerabilities, triage produces VEX statements (`not_affected` with justification, `affected`, `fixed`).

**Vulnerability report from outside.** Reporter submits via the portal → acknowledgement and tracking ID → security team triages, links to project/component → if actively exploited, the CRA reporting clock (24h / 72h / 14 days) is shown and tracked → advisory published as CSAF when fixed.

## Finding identity

Findings must keep the same identity across scans so triage decisions survive. Each finding gets a fingerprint built from rule ID, logical location (namespace/class/method), file path relative to repo root, and a hash of the normalised code region. Stored in SARIF `partialFingerprints`. Details in [data-model.md](data-model.md).

## Deployment

| Mode | Shape |
|---|---|
| Single node (on-prem, small teams) | Docker Compose: server, worker, PostgreSQL, local filesystem storage |
| Kubernetes (cloud or on-prem) | Helm chart; any S3-compatible store; external PostgreSQL |
| Air-gapped | `mrsecscan download-db` on a connected machine writes OSV ecosystem databases and KEV; scans use `--offline-db`. The server refreshes KEV from the feed or from a copied file |
| CLI only | No server: CLI writes SARIF, SBOM and an HTML report locally |
| Scanner images | All-in-one `mrsecscan-scanner`, or a slim image: `mrsecscan-scanner-base`, `-cpp`, `-dotnet`, `-java`, `-rust` (ADR 0025) |

Authentication via OIDC (for example Keycloak on-prem, or JetBrains Hub, Entra ID, Google in the cloud). Roles: admin, security lead, developer, auditor (read-only), reporter (portal only).

## Security of mrSecScan itself

mrSecScan follows its own rules: it scans itself in CI, publishes its own SBOM with each release, signs release artefacts (Sigstore/cosign), and has a [security policy](../SECURITY.md).

## Open questions

- Blazor vs a TypeScript SPA for the portal (affects contributor pool).
- ~~Whether the Rider plugin needs a ReSharper backend component~~ Resolved: front end only (ADR 0012).
- Database choice is PostgreSQL only; SQLite for CLI-only mode?
