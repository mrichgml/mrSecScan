# ADR 0015: Blazor static SSR portal and public disclosure intake

Status: Accepted 2026-12-19 (owner chose Blazor over a TypeScript SPA on 2026-12-19)

## Context

Step 4 needs a web portal. Its first job is public: let anyone report a vulnerability (CRA Annex I Part II,
PSTI, ISO/IEC 29147) and publish `security.txt` (RFC 9116). Later it needs staff pages (inbox, dashboards,
reports). ADR 0004 left Blazor vs a TypeScript SPA open; the owner chose Blazor.

## Decision

- Host the portal **inside the existing server** (`src/MrSecScan.Server/Portal`) with Razor components and
  **static server-side rendering**: plain HTML forms posting back to the server, no `blazor.web.js`, no WebSocket,
  no WebAssembly. Public pages then work without JavaScript and can carry a CSP with no script sources.
- Staff pages that need interactivity may later opt into interactive server rendering per page, behind OIDC.
- Reports are stored in PostgreSQL (`VulnerabilityReports`, `VulnerabilityReportEvents`) with an append-only
  history like finding triage.
- Reporters get a tracking id and a random secret code; only its SHA-256 is stored. No reporter accounts.
- Abuse controls: anti-forgery, honeypot field, per-address fixed-window rate limit, length limits, strict headers.
- No attachments in the first version.

## Consequences

- One deployable keeps install simple (Compose and Helm unchanged apart from settings).
- The public pages share a process with the API, so operators must only expose the public paths until OIDC and
  roles exist (documented in `docs/portal.md`).
- The rate limit is per instance and in memory; several replicas multiply it. Move it to PostgreSQL or Redis if
  that matters.
