# mrSecScan server

The server stores scan results and manages findings over time: which findings are new, which have been fixed, which came back, and what people decided about each one. It is an ASP.NET Core (.NET 10) API backed by PostgreSQL. The portal (step 4), Rider plugin and YouTrack sync (step 3) and the TeamCity runner all talk to this API.

Status: first slice (API keys, upload, findings, triage). See [STATUS.md](../STATUS.md) for what is next and [ADR 0007](adr/0007-server-api-and-storage.md) for the design decisions.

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

dotnet run --project src/MrSecScan.Server -- --urls http://127.0.0.1:5080
```

The database schema is created and upgraded at start-up (EF Core migrations). Set `MrSecScan__MigrateOnStartup=false` to apply migrations separately (`dotnet tool run dotnet-ef database update --project src/MrSecScan.Server`).

Put the server behind a TLS-terminating reverse proxy in production. The CLI refuses to send an API key over plain http except to localhost.

## Uploading results

```
export MRSECSCAN_API_KEY=<key>
mrsecscan scan . -o results.sarif --sbom bom.cdx.json
mrsecscan upload results.sarif --server https://scan.example.org --project my-service \
  --branch "$BRANCH" --commit "$COMMIT" --sbom bom.cdx.json
```

The project is created on first upload; its default branch is `main` unless created with `POST /api/projects`.

## How findings are tracked

Each result in the SARIF carries the `mrSecScan/v1` fingerprint (see [data-model.md](data-model.md)). A fingerprint is one finding per project.

| Upload on... | Effect |
|---|---|
| any branch | New fingerprints create findings in state `new`. Known ones get `last_seen` updated. |
| the default branch | A finding in state `fixed` that is reported again becomes `reopened`. An open or triaged finding that is **not** reported, by an engine that **did** run in this scan, becomes `fixed`. Findings from engines that did not run are left alone. |

Branch scans never mark findings fixed, so a feature branch that skips a directory cannot close findings on main.

Every state change, by a scan or a person, is written to an append-only history (`triage_events`) with actor, time and reason. This is the audit trail for CRA vulnerability handling evidence.

## Triage rules

| State | Set by | Needs |
|---|---|---|
| `new`, `confirmed` | person | — |
| `false_positive`, `wont_fix` | person | reason |
| `accepted_risk` | person | reason and a future expiry date |
| `fixed`, `reopened` | scans only | — |

A finding in state `fixed` cannot be triaged; a scan reopens it if it comes back.

## API

All `/api` routes need the `X-Api-Key` header.

| Method and path | Purpose |
|---|---|
| `GET /health` | Readiness: server up and database reachable (no key) |
| `GET /health/live` | Liveness: process up, no database check (no key) |
| `GET /api/projects`, `POST /api/projects` | List, create (`{name, repositoryUrl, defaultBranch}`) |
| `GET /api/projects/{id}` | One project |
| `POST /api/scans` | Upload `{project, branch, commit, sarif, sbom}`; returns counts of new, fixed, reopened and open by severity |
| `GET /api/projects/{id}/scans` | Latest 100 scans |
| `GET /api/scans/{id}/sarif`, `/sbom` | Stored originals |
| `GET /api/projects/{id}/findings?state=&severity=&kind=&skip=&take=` | Findings, most severe first. `state=open` means new, confirmed or reopened |
| `GET /api/findings/{id}`, `/history` | One finding and its audit trail |
| `POST /api/findings/{id}/triage` | `{state, reason, expires, justification}`; `justification` is an optional VEX justification for dependency findings, see [vex.md](vex.md) |
| `GET /api/projects/{id}/vex?format=cyclonedx\|csaf` | VEX document from the triage state of dependency findings, see [vex.md](vex.md) |
| `PUT /api/projects/{id}/youtrack` | `{project, minSeverity}`: turn YouTrack sync on (project short name) or off (null). See [youtrack.md](youtrack.md) |
| `POST /api/projects/{id}/youtrack/sync` | Run the YouTrack sync now; returns created, linked, pulled, pushed and errors |

## Tests

`tests/MrSecScan.Tests/ServerApiTests.cs` host the real server against PostgreSQL, one throwaway database per test. They run when `MRSECSCAN_TEST_POSTGRES` holds a connection string for a role with `CREATEDB` (CI sets it); otherwise they are skipped.

```
MRSECSCAN_TEST_POSTGRES="Host=localhost;Username=mrsecscan;Password=mrsecscan" dotnet test
```
