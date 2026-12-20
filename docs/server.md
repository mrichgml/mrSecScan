# mrSecScan server

The server stores scan results and manages findings over time: which findings are new, which have been fixed, which came back, and what people decided about each one. It is an ASP.NET Core (.NET 10) API backed by PostgreSQL. The portal (step 4), Rider plugin and YouTrack sync (step 3) and the TeamCity runner all talk to this API.

Status: API keys with roles for machines, OIDC sign-in for people ([staff-sign-in.md](staff-sign-in.md)), upload, findings, triage, portal, reporting clock. See [STATUS.md](../STATUS.md) for what is next and [ADR 0007](adr/0007-server-api-and-storage.md) for the design decisions.

## Running it

Needs the .NET 10 SDK and PostgreSQL 14 or later (CI uses 16).

```
# 1. A database role that can create the database (or create it yourself first).
createuser --createdb --pwprompt mrsecscan

# 2. An API key: keep the key secret; configure only its SHA-256 hash.
KEY=$(openssl rand -hex 32); echo "key: $KEY"
HASH=$(printf '%s' "$KEY" | sha256sum | cut -d' ' -f1)

# 3. Configure with environment variables (or appsettings.json).
export ConnectionStrings__Default="Host=localhost;Database=mrsecscan;Username=mrsecscan;Password=..."
export MrSecScan__ApiKeys__0__Name=teamcity          # recorded as the actor in the audit trail
export MrSecScan__ApiKeys__0__Sha256=$HASH
export MrSecScan__ApiKeys__0__Role=triager         # viewer, triager or admin (default admin)
# Configured keys keep working. An admin can also create keys with POST /api/api-keys; those are stored as hashes.

dotnet run --project src/MrSecScan.Server -- --urls http://127.0.0.1:5080
```

The database schema is created and upgraded at start-up (EF Core migrations), and component rows are filled from existing default-branch SBOMs when the inventory table is empty for a project. The server refreshes the CISA KEV catalogue every 24 hours unless `MrSecScan__Kev__RefreshIntervalHours` is 0; see [deployment.md](deployment.md). Set `MrSecScan__MigrateOnStartup=false` to apply migrations separately (`dotnet tool run dotnet-ef database update --project src/MrSecScan.Server`).

Put the server behind a TLS-terminating reverse proxy in production. The CLI refuses to send an API key over plain http except to localhost.

## Uploading results

```
export MRSECSCAN_API_KEY=<key>
mrsecscan scan . -o results.sarif --sbom bom.cdx.json
# or: mrsecscan scan . -o results.sarif --sbom bom.spdx.json --sbom-format spdx
mrsecscan upload results.sarif --server https://scan.example.org --project my-service \
  --branch "$BRANCH" --commit "$COMMIT" --sbom bom.cdx.json
```

The project is created on first upload; its default branch is `main` unless created with `POST /api/projects`. A Perforce depot path such as `//depot/Product/MAIN` can be the default branch. The server treats a trailing `/` and a trailing `/...` as the same path, so `//depot/Product/MAIN/...` matches `//depot/Product/MAIN`. Names can be up to 1024 characters. See [perforce.md](perforce.md). If two uploads create the same new project at once, the unique index on the project name rejects one insert and that upload reads the project the other upload created.

## How findings are tracked

Each result in the SARIF carries the `mrSecScan/v1` fingerprint (see [data-model.md](data-model.md)). A fingerprint is one finding per project.

| Upload on... | Effect |
|---|---|
| any branch | New fingerprints create findings in state `new`. Known ones get `last_seen` updated. |
| the default branch | A finding in state `fixed` that is reported again becomes `reopened`. An open or triaged finding that is **not** reported, by an engine that **did** run in this scan, becomes `fixed`. Findings from engines that did not run are left alone. |

Branch scans never mark findings fixed, so a feature branch that skips a directory cannot close findings on main.

An upload whose branch is `shelf/<changelist>` is a preview of a TeamCity personal build. The server stores the scan and returns the findings that are new: fingerprints the project has never stored, and fingerprints a scan already marked fixed. The upload does not create, refresh, fix or reopen findings, and it does not change the component inventory. See [perforce.md](perforce.md).

Each finding stores `introducedCommit` (the commit or changelist of the scan that first recorded it) and `fixedCommit` (the commit or changelist of the default-branch scan that last marked it fixed). Reopening clears `fixedCommit`.

When a default-branch upload includes an SBOM, the server replaces that project's rows in `SbomComponents` with the components of that SBOM (name, version, package URL, licence and scope). A branch scan, or a default-branch scan with no SBOM, leaves the stored inventory alone. On start-up, after migrations, the server fills the table from the latest default-branch SBOM of any project that has no rows yet. `GET /api/components?purl=` and the staff page `/staff/components` search that inventory. A query with no version matches every version of the package. A prefix matches on a package URL boundary, so `pkg:maven/g` matches `pkg:maven/g/a` and not `pkg:maven/group`. Version ranges use dotted numeric comparison; a pre-release sorts before its release.

Every state change, by a scan or a person, is written to an append-only history (`triage_events`) with actor, time and reason. This is the audit trail for CRA vulnerability handling evidence.

## Duplicates across engines

Several engines often report the same problem. After each upload the server groups SAST findings from different
engines at the same file and line that share a CWE ([ADR 0014](adr/0014-cross-engine-dedup.md)). The most severe
(then oldest) finding is the primary; the others carry `duplicateOfId`.

- Lists and open counts show primaries only; add `includeDuplicates=true` to see all.
  `GET /api/findings/{id}/duplicates` lists the other engines' reports of a primary.
- Triage on a primary is copied to its duplicates (audited). A duplicate that appears later takes the decision
  already made on the primary.
- YouTrack issues are raised for primaries only.

## Triage rules

| State | Set by | Needs |
|---|---|---|
| `new`, `confirmed` | person | — |
| `false_positive`, `wont_fix` | person | reason |
| `accepted_risk` | person | reason and a future expiry date |
| `fixed`, `reopened` | scans only | — |

A finding in state `fixed` cannot be triaged; a scan reopens it if it comes back.

## Accepted-risk expiry

Accepting a risk is never permanent. A background job (hourly by default) checks every accepted risk:

- **Before expiry** (14 days by default) it sends an `accepted_risk.expiring` notification and, if the finding is
  linked to YouTrack, adds a comment to the issue at the next sync. Each expiry date is warned about once; a
  failed notification is retried at the next run.
- **On the expiry date** it moves the finding back to `confirmed`, with the old reason kept in the new reason and
  an audit entry by actor `mrsecscan`. It sends `accepted_risk.expired`, and the next YouTrack sync applies the
  reopened command (`ReopenedCommand`, default `State Reopened`) with a comment. Any VEX justification is cleared,
  so the VEX export says "affected" again until someone decides.

`GET /api/accepted-risks?expiringWithinDays=30` lists accepted risks across all projects, soonest first, for a
review meeting. `POST /api/accepted-risks/check` runs the job now.

| Setting | Default | Meaning |
|---|---|---|
| `MrSecScan:RiskExpiry:CheckIntervalMinutes` | 60 | How often the job runs; 0 turns it off. |
| `MrSecScan:RiskExpiry:WarnDaysBefore` | 14 | Days of warning; 0 turns warnings off. |
| `MrSecScan:Notifications:WebhookUrl` | empty | Global webhook. Empty leaves it off. Slack format posts `event`, `text`, `project`, `findingId`, `title`, `severity`, `path`, `line`, `expires` and `youTrackIssueId`. |
| `MrSecScan:Notifications:WebhookFormat` | slack | `slack` (JSON above; Slack and Mattermost accept the `text` field) or `teams` (a MessageCard for a Teams Workflows webhook). |
| `MrSecScan:Notifications:AllowHttp` | false | Allow a plain http webhook on a private network. |
| `MrSecScan:Notifications:Smtp:Host` | empty | SMTP host. Email stays off until host, from address and at least one recipient are set. |
| `MrSecScan:Notifications:Smtp:Port` | 587 | SMTP port. |
| `MrSecScan:Notifications:Smtp:Username`, `Password` | empty | SMTP login, when the relay needs one. |
| `MrSecScan:Notifications:Smtp:From`, `To` | empty | Sender and recipients. `To` is a list (`To:0`, `To:1`, …). |
| `MrSecScan:Notifications:Smtp:StartTls` | true | Use STARTTLS. |
| `MrSecScan:Notifications:Digest` | false | Hold accepted-risk finding notifications and send one digest per day. Reporting-clock and portal alerts stay immediate. |
| `MrSecScan:Notifications:DigestHourUtc` | 8 | UTC hour of the daily digest. |

A project can set its own webhook with `PUT /api/projects/{id}/notifications` (`{webhookUrl, webhookFormat}`, admin). Finding notifications for that project go to the project webhook instead of the global one. Email, when configured, still receives them. GET returns only whether a project webhook is set, plus its format. `POST /api/notifications/digest` sends the queued digest now.

## API

All `/api` routes need the `X-Api-Key` header. GET and HEAD need the key's role to be at least `viewer`, other methods `triager`, and the YouTrack settings `admin` (see [staff-sign-in.md](staff-sign-in.md)). On a project route the effective role is the higher of that global role and any grant for the key on that project.

The OpenAPI document for those routes is at `GET /openapi/v1.json`. It needs no API key, so a client can read the contract before it has one. The document lists only `/api` routes and declares the `X-Api-Key` header as an API-key security scheme named `ApiKey`. Health checks, the portal and the staff pages are left out.

| Method and path | Purpose |
|---|---|
| `GET /health` | Readiness: server up and database reachable (no key) |
| `GET /health/live` | Liveness: process up, no database check (no key) |
| `GET /api/projects`, `POST /api/projects` | List, create (`{name, repositoryUrl, defaultBranch}`) |
| `GET /api/projects/{id}` | One project |
| `POST /api/scans` | Upload `{project, branch, commit, sarif, sbom}`; returns counts of new, fixed, reopened, open by severity, and new findings by severity (`newBySeverity`). `branch` may be a Git branch or a Perforce depot path, and `commit` may be a changelist. `sbom` may be CycloneDX or SPDX 2.3 JSON; SPDX is stored as CycloneDX |
| `GET /api/projects/{id}/scans?skip=&take=` | Scans, newest first. `skip` defaults to 0. `take` defaults to 100 and is capped at 500 |
| `GET /api/scans/{id}/sarif` | Stored SARIF |
| `GET /api/scans/{id}/sbom?format=cyclonedx\|spdx` | Stored CycloneDX SBOM, or SPDX 2.3 converted from it. Default format is CycloneDX. See [sbom.md](sbom.md) |
| `GET /api/components?purl=` | Projects whose latest default-branch SBOM contains a matching component. `purl` may be a package URL, a prefix (`pkg:maven/org.apache.logging.log4j/`), an exact version, or a version range (`@>=2.0.0,<2.15.0` or `@[2.0.0,2.15.0)`). At most 500 matches |
| `GET /api/projects/{id}/findings?state=&severity=&kind=&path=&includeDuplicates=&skip=&take=` | Findings, most severe first. `state=open` means new, confirmed or reopened. `path` is an exact match on the stored finding path, so a client can ask for one file. Duplicates from other engines are left out unless `includeDuplicates=true` |
| `GET /api/findings/{id}/duplicates` | Other engines' reports of the same problem |
| `GET /api/findings/{id}`, `/history` | One finding and its audit trail |
| `POST /api/findings/{id}/triage` | `{state, reason, expires, justification}`; `justification` is an optional VEX justification for dependency findings, see [vex.md](vex.md) |
| `GET /api/projects/{id}/vex?format=cyclonedx\|csaf` | VEX document from the triage state of dependency findings, see [vex.md](vex.md) |
| `PUT /api/projects/{id}/youtrack` | `{project, minSeverity}`: turn YouTrack sync on (project short name) or off (null). See [youtrack.md](youtrack.md) |
| `PUT /api/projects/{id}/notifications` | Admin only. `{webhookUrl, webhookFormat}`: project webhook for finding notifications, or null to use the global webhook. `webhookFormat` is `slack`, `teams`, or null. |
| `POST /api/notifications/digest` | Send the queued daily digest now. Returns `{sent}` with the number of finding notifications included. |
| `GET /api/accepted-risks?expiringWithinDays=` | Accepted risks across projects, soonest expiry first |
| `POST /api/accepted-risks/check` | Run the accepted-risk expiry job now; returns expired, warned and errors |
| `GET /api/kev` | Stored CISA KEV catalogue: entry count, fetch time and source |
| `POST /api/kev/refresh` | Triager. Refresh KEV from the configured feed or `SourceFile` and flag matching dependency findings |
| `GET /api/reports?status=`, `GET /api/reports/{id}`, `POST /api/reports/{id}` | Vulnerability reports from the public portal, see [portal.md](portal.md) |
| `GET/POST /api/regulatory-cases`, `GET/PATCH /api/regulatory-cases/{id}`, `POST .../submissions`, `GET .../draft?stage=`, `POST .../close`, `POST /api/regulatory-cases/check` | CRA Art. 14 / NIS2 Art. 23 reporting clock, see [reporting-clock.md](reporting-clock.md) |
| `GET /api/projects/{id}/metrics?days=`, `/notice`, `/evidence-pack` | Time-to-fix metrics, third-party notices, evidence pack zip; see [compliance-reports.md](compliance-reports.md) |
| `GET /.well-known/security.txt` | RFC 9116 file (no key), see [portal.md](portal.md) |
| `GET /.well-known/csaf/…` | CSAF provider metadata, directory index and signed VEX documents (no key), see [vex.md](vex.md) |
| `POST /api/projects/{id}/youtrack/sync` | Run the YouTrack sync now; returns created, linked, pulled, pushed and errors |
| `GET /api/api-keys`, `POST /api/api-keys`, `POST /api/api-keys/{id}/revoke` | Admin only. Create stores a SHA-256 hash and returns the plaintext key once. List never returns the key or the hash. Revoke stops that database key. Keys in configuration are unchanged |
| `GET`/`POST /api/projects/{id}/grants`, `DELETE /api/projects/{id}/grants/{grantId}` | Admin on that project. Optional grants for an OIDC user, group or API key. See [staff-sign-in.md](staff-sign-in.md) |

## Tests

`tests/MrSecScan.Tests/ServerApiTests.cs` host the real server against PostgreSQL, one throwaway database per test. They run when `MRSECSCAN_TEST_POSTGRES` holds a connection string for a role with `CREATEDB` (CI sets it); otherwise they are skipped.

```
MRSECSCAN_TEST_POSTGRES="Host=localhost;Username=mrsecscan;Password=mrsecscan" dotnet test
```
