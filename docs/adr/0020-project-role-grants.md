# ADR 0020: Optional per-project role grants, with global roles as the fallback

Status: Accepted 2026-12-20

## Context

ADR 0017 gave every signed-in person and every API key one global role: viewer, triager or admin. That is enough
for a single security team, and it stays the default. Organisations that scan several products need to give a
contractor, a product team or a CI key access to one project without opening the others. ADR 0017 left that mapping
as future work.

## Decision

- A project may have optional grants. Each grant names one subject and one role (viewer, triager or admin):
  an OIDC user (`sub`), an OIDC group (a value of the configured role claim), or an API key (configuration key name,
  database key name, or database key id).
- The effective role on a project is the higher of the caller's global role and any matching grant. A global role
  is the fallback, so existing keys and group mappings keep working with no grants configured. A grant can raise
  access on one project. It does not take away a global role.
- A person with no global role may sign in when at least one grant matches them. They see only the projects those
  grants cover. Reports and reporting-clock cases that are not linked to a project stay visible only to a global role.
- Every project-scoped API route and staff page checks the effective role: reading needs viewer, triage and uploads
  need triager, and YouTrack, notification settings and grant management need admin on that project.
- Creating a project, listing or revoking API keys, and the organisation-wide jobs (accepted-risk check, digest,
  reporting-clock check) still need the global role.
- Admins manage grants with `GET`/`POST /api/projects/{id}/grants`, `DELETE /api/projects/{id}/grants/{grantId}`,
  and the staff page `/staff/projects/{id}/access`. Grants are stored in PostgreSQL (migration `ProjectRoleGrants`).

## Consequences

- The staff cookie keeps the OIDC subject and the group claim values, not only the mapped mrSecScan roles, so a
  grant can match a group that is not itself a global role.
- A global viewer still sees every project. Restricting someone who already has a global role is done by removing
  that global mapping and granting the projects they should see.
- Tests cover allowed and denied access for project reads, findings, triage, scans, VEX, compliance downloads,
  YouTrack and notification settings, grants, linked reports and cases, and the staff pages.
