# Staff sign-in and roles

People on the security team sign in to the staff pages (`/staff`) with your organisation's OpenID Connect
provider: Keycloak, Authentik, Authelia, Zitadel, Microsoft Entra ID, Okta, Google and others. Machines (CI, the
CLI, the Rider plugin, scripts) keep using API keys on `/api`. The two never mix: a staff cookie does not work on
`/api`, and an API key does not open the staff pages, so the JSON API needs no CSRF protection.

## Roles

| Role | Can |
|---|---|
| `viewer` | Read findings, reports and reporting-clock cases |
| `triager` | Viewer, plus triage findings, upload scans, update reports, record submissions and close cases |
| `admin` | Triager, plus integration settings (YouTrack per project) and API key management |

Each role includes the ones below it in the table. On the API, GET and HEAD need `viewer`; everything else needs
`triager`. `PUT /api/projects/{id}/youtrack`, `PUT /api/projects/{id}/notifications` and the API key routes (`GET`/`POST /api/api-keys`, `POST /api/api-keys/{id}/revoke`) need `admin`.

## Staff pages

| Path | What |
|---|---|
| `/staff` | Dashboard: open reporting-clock cases with their next deadline, open vulnerability reports, open findings per project by severity |
| `/staff/findings` | Findings browser. Query filters: `project` (project id), `severity`, `state` (`open` by default, or `all` or one state), `engine`. Duplicates are hidden; the first 100 matches are shown |
| `/staff/findings/{id}` | One finding and its triage history, including the commit or changelist that introduced it and the one that fixed it. A triager sets a manual state with the same rules as `POST /api/findings/{id}/triage` (reason, future expiry for accepted risk, optional VEX justification). The change, including copies onto open duplicates, is recorded with the person's name |
| `/staff/reports`, `/staff/reports/{id}` | Report inbox; triagers change status, write to the reporter (or an internal note), and start a reporting-clock case from the report |
| `/staff/projects/{id}` | Project metrics, NOTICE and evidence pack download ([compliance-reports.md](compliance-reports.md)) |
| `/staff/projects/{id}/access` | Project grants. An admin on that project adds or removes a grant for an OIDC user, group or API key |
| `/staff/cases`, `/staff/cases/{id}` | Reporting clock: deadlines per stage, the draft text for each stage, record a submission, close the case |

Starting a case from a report uses the same rules as `POST /api/regulatory-cases` with `vulnerabilityReportId`:
the title, product, versions and description are copied, the became-aware time is now, and the opened event is
recorded with the triager's name. The page then opens the new case. A viewer can read the finding and report
pages and cannot post those forms.

Everything a person changes is recorded with their name (`preferred_username`, else `name`, else `email`). The
pages use no JavaScript, are never cached (`Cache-Control: no-store`) and run under the same strict CSP as the
public portal. Each staff form keeps a non-null model while the page loads, so a render that happens before
the page finishes loading still returns the form.

## Setting up your provider

1. Create a client (application) in your provider:
   - type: web application, authorization code flow; PKCE is always used, so a public client also works;
   - redirect URI: `https://<your server>/staff/signin-oidc`;
   - post-logout redirect URI: `https://<your server>/staff/signout-callback-oidc`;
   - scopes: `openid profile email`;
   - put the person's groups or roles into the ID token (or user info) as a claim, for example `roles` or `groups`.
2. Configure mrSecScan (environment variables shown; `appsettings.json` works too):

```
MrSecScan__Oidc__Authority=https://keycloak.example.com/realms/acme
MrSecScan__Oidc__ClientId=mrsecscan
MrSecScan__Oidc__ClientSecret=...                  # confidential clients only
MrSecScan__Oidc__RoleClaimType=groups              # default: roles
MrSecScan__Oidc__AdminValues__0=security-admins
MrSecScan__Oidc__TriagerValues__0=security-team
MrSecScan__Oidc__ViewerValues__0=engineering
```

| Setting | Default | Meaning |
|---|---|---|
| `Authority` | empty | Issuer URL (https). Empty turns the staff pages off |
| `ClientId`, `ClientSecret` | empty | Client registration |
| `RoleClaimType` | `roles` | Claim with group or role values |
| `AdminValues`, `TriagerValues`, `ViewerValues` | empty | Claim values that grant each role; the highest match wins |
| `GetClaimsFromUserInfoEndpoint` | false | Read the role claim from user info too (some providers leave groups out of the ID token) |
| `SessionHours` | 8 | Sliding session length (1 to 24) |
| `AllowHttpAuthority` | false | Local test providers only |

Someone who signs in without any mapped value sees "No access", unless a project grant matches their subject or one
of their groups. In Docker Compose use the `OIDC_*` variables in `deploy/compose/docker-compose.yml`; in Helm the
`oidc` values.

## Project grants

Global roles are the fallback. With no grants, every viewer, triager and admin can use every project, as before.

An admin on a project can grant a higher role on that project, or give access to someone who has no global role:

| Subject kind | Subject |
|---|---|
| `user` | The person's OIDC `sub` |
| `group` | A value of `RoleClaimType` (kept on the staff session even when it is not a global role) |
| `apiKey` | The API key name, or the id of a key created with `POST /api/api-keys` |

The effective role on a project is the higher of the global role and any matching grant. A grant does not remove a
global role. To limit someone who already has a global viewer role, remove that global mapping and grant only the
projects they should see.

Reading a project needs viewer on it. Triage, scan upload and YouTrack sync need triager. YouTrack settings,
notification settings and grant management need admin. Creating a project and the API key routes still need the
global role.

```
GET    /api/projects/{id}/grants
POST   /api/projects/{id}/grants          { "subjectKind": "group", "subject": "shop-team", "role": "triager" }
DELETE /api/projects/{id}/grants/{grantId}
```

Reports and reporting-clock cases linked to a project follow that project's role. A report or case with no project
is visible only to a global role.

## API key roles

Give each configured API key the least role it needs with `MrSecScan__ApiKeys__N__Role` (Helm: `apiKeys.roles`):
`triager` for CI that uploads scans, `viewer` for read-only dashboards. A key with no role is `admin`, so keys
configured before roles existed keep working. Those configuration keys stay valid after database keys exist.

An admin API key can create more keys with `POST /api/api-keys` (`{name, role}`). The response includes the
plaintext key once. The database stores only the SHA-256 hash. `GET /api/api-keys` lists name, role and whether
the key is revoked, and never returns the key or the hash. `POST /api/api-keys/{id}/revoke` stops a database key.
If `role` is omitted, the new key is a `viewer`.

## Notes

- The staff session cookie is `HttpOnly`, `SameSite=Lax` and limited to `/staff`. Serve the server over https
  (behind your reverse proxy, set `MrSecScan__Portal__TrustedProxies__0` so the scheme is known) so it is also `Secure`.
- When you expose the public portal to the internet, you can keep `/staff` internal in the same way as `/api`
  (see [portal.md](portal.md)), or expose it too: it requires sign-in.
- Global roles apply to every project. Optional per-project grants can add access or raise a role on one project
  (ADR 0020). A grant does not lower a global role.
