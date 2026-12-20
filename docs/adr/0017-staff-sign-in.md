# ADR 0017: OIDC sign-in for staff pages, API keys for machines, three global roles

Status: Accepted 2026-12-20

## Context

Until now every API key could read and change everything, and people had no way to use mrSecScan except through
the API. Step 4 needs staff pages for the vulnerability report inbox and the reporting clock, and organisations
expect single sign-on with their existing identity provider and least privilege.

## Decision

- People sign in with OpenID Connect (authorization code flow with PKCE, query response mode) using the ASP.NET Core
  OIDC handler (MIT). Any standards-compliant provider works; nothing provider-specific is built in.
- A sign-in creates a small cookie principal (subject, name, email, mrSecScan roles). Tokens are not stored.
- Three global roles: viewer, triager, admin. Provider group or role claim values map to them in configuration.
- The cookie is only for `/staff` pages; `/api` accepts only API keys. This keeps the JSON API free of CSRF risk and
  keeps machine and human credentials apart. Staff pages call the same services as the API.
- API keys get an optional role; an unset role means admin for backward compatibility.
- `Microsoft.Bcl.Cryptography` is pinned to 10.0.16 because Microsoft.IdentityModel 8.x pulls in 10.0.2, which has
  a known vulnerability (GHSA-jhxf-6qff-p2jg).

## Consequences

- No user database in mrSecScan: who belongs to the security team is managed in the identity provider.
- Roles are global. Per-project roles need a mapping of groups to projects; that is future work.
- Tests run the full code flow against an in-process fake provider (discovery, JWKS, token endpoint).
