# ADR 0007: Server API, PostgreSQL storage and interim API-key authentication

**Status:** Accepted, 2026-12-19 (agent decision within the agreed plan; owner may revisit)

## Context
Step 2 needs a server that keeps findings across scans so they can be triaged, tracked to a fix and reported on. The architecture (docs/architecture.md) and ADR 0004 already chose .NET 10 and PostgreSQL. Open questions were the data access library, how to authenticate CI uploads before single sign-on exists, and where to keep the raw SARIF and SBOM files.

## Decision
- ASP.NET Core minimal APIs, EF Core 10 with the Npgsql provider (PostgreSQL licence) and code-first migrations committed under `src/MrSecScan.Server/Data/Migrations`. Migrations run at start-up by default.
- The server accepts only SARIF produced by the mrSecScan CLI (it needs the `mrSecScan/v1` fingerprint). Other tools' SARIF is converted by the CLI first.
- A finding is identified by (project, fingerprint). Only default-branch scans mark findings fixed or reopened, and only for engines that ran in that scan.
- Triage history is append-only and records the actor for every change.
- Authentication for now is API keys in the `X-Api-Key` header, stored as SHA-256 hashes in configuration and compared in constant time. This suits CI (TeamCity) and the CLI. OIDC sign-in for people (Keycloak or any OIDC provider, including Entra ID and YouTrack Hub) with roles comes with the portal and Rider plugin in steps 3 and 4.
- Raw SARIF and SBOM are stored in `jsonb` columns on the scan row for now.

## Consequences
- Any holder of an API key can read and triage every project; per-project roles arrive with OIDC.
- Large SARIF files make the scans table large. Move originals to object storage (S3-compatible, e.g. MinIO, or the file system for on-premise) when retention rules are added.
- Integration tests need PostgreSQL; CI runs it as a service container and tests are skipped locally without `MRSECSCAN_TEST_POSTGRES`.
