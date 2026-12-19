# Roadmap

Agreed with the project owner on 2026-12-19. Detailed task status lives in [STATUS.md](../STATUS.md).

## Step 1: Foundation and compliance map
Repo, licence, open source policy, architecture, engine choices, data model, compliance requirements matrix, CI licence/vulnerability check, handoff docs.

## Step 2: Core scanning service
- `mrsecscan` CLI with engine adapters. **C++ first** (largest gap to Coverity), then C#, Java; Rust and F# after.
- SBOM generation and vulnerability matching; licence policy engine.
- Server API, PostgreSQL schema, finding fingerprinting.
- Docker Compose and Helm packaging; offline intel bundles.
- TeamCity build runner with quality gates.
- Fixture projects per language with known vulnerabilities for regression tests.

## Step 3: Triage, fixing and JetBrains integration
- Triage workflow, suppressions, audit log, VEX output.
- Two-way YouTrack sync with deduplication.
- Rider plugin: inline findings, triage actions, fix guidance, local scan.

## Step 4: Portal and reporting
- Web portal: dashboards, project views, public coordinated vulnerability disclosure intake, security.txt.
- CRA / NIS2 reporting clock with draft notifications.
- Reports: SBOM/VEX/CSAF export, compliance evidence pack, licence attribution (NOTICE) generation, time-to-fix metrics.

## Later
Cross-translation-unit C++ analysis (CodeChecker), deeper F# analyzers, custom taint rules, AI-assisted fix suggestions (optional, pluggable, off by default).
