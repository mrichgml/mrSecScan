# YouTrack integration

mrSecScan keeps findings and YouTrack issues in step, so developers work in YouTrack while mrSecScan keeps the audit trail. Decision record: [ADR 0011](adr/0011-youtrack-sync.md).

## What it does

| Direction | When | What happens |
|---|---|---|
| mrSecScan → YouTrack | An open finding is at or above the project's minimum severity (default **high**) and has no issue | An issue is created: "[mrSecScan] high: <title>", with severity, rule, CWE links, component, location, a link back to the server and the finding's fingerprint. Optional commands set type and priority |
| mrSecScan → YouTrack | A default-branch scan marks the finding **fixed** | `State Fixed` is applied with a comment naming the scan |
| mrSecScan → YouTrack | A scan reports it again (**reopened**) | `State Reopened` is applied with a comment |
| YouTrack → mrSecScan | Someone moves the issue to a mapped state | The finding's triage state changes, recorded in its history with actor `youtrack` and the issue id |

Default state mapping (change it with `StateMap`):

| YouTrack state | mrSecScan state |
|---|---|
| Open, In Progress | confirmed |
| Won't fix | wont_fix |
| Can't Reproduce, Obsolete | false_positive |

States not in the map (Submitted, Fixed, Verified, Duplicate...) do not change the finding. Only a scan can mark a finding fixed: moving the issue to Fixed in YouTrack does not close it in mrSecScan until a scan no longer reports it. `accepted_risk` cannot be set from YouTrack because it needs an expiry date. Set it in mrSecScan.

A YouTrack state is applied once, when it changes. If someone then triages the finding in mrSecScan, the next sync does not overwrite it.

Safety limits: at most `MaxIssuesPerSync` (default 50) issues are created per project per sync. Before creating an issue, the sync searches YouTrack for the fingerprint, so an interrupted sync never creates duplicates.

## Set-up

1. In YouTrack, create a user for the integration (for example `mrsecscan`). Give it permission to create and update issues in the target project, then create a **permanent token** for it.
2. Configure the server. Keep the token in a secret, never in `appsettings.json`:

   ```
   MrSecScan__YouTrack__BaseUrl=https://yourcompany.youtrack.cloud/
   MrSecScan__YouTrack__Token=perm:...
   MrSecScan__YouTrack__ServerPublicUrl=https://mrsecscan.example.org/   # optional, for links
   MrSecScan__YouTrack__CreateCommand=Type Bug tag security             # optional
   MrSecScan__YouTrack__SeverityCommands__critical=Priority Show-stopper # optional
   MrSecScan__YouTrack__SyncIntervalMinutes=15                          # 0 = only on demand
   ```

   - **Docker Compose:** set `YOUTRACK_URL` and `YOUTRACK_TOKEN` in `.env`.
   - **Helm:** add the variables with `extraEnv`, and take the token from a Secret with `valueFrom.secretKeyRef`.
3. Turn sync on for a project and choose the threshold:

   ```
   curl -X PUT -H "X-Api-Key: $KEY" -H "Content-Type: application/json" \
     -d '{"project":"SEC","minSeverity":"high"}' https://mrsecscan.example.org/api/projects/<id>/youtrack
   ```

4. Sync runs every `SyncIntervalMinutes`. You can also run it straight away with `POST /api/projects/<id>/youtrack/sync`. The response gives the number of issues created, linked, pulled and pushed, plus any errors.

Commands such as `State Fixed`, `Type Bug` or `Priority Show-stopper` use the YouTrack command language. Change them to match your project's fields (`FixedCommand`, `ReopenedCommand`, `CreateCommand`, `SeverityCommands`, `StateField`).

## Limits (planned work in STATUS.md)

- One YouTrack server per mrSecScan server.
- Polling, not webhooks: YouTrack changes arrive at the next sync.
- Comments in YouTrack are not copied to mrSecScan.
- Tested against a fake YouTrack API in CI. Check it against your YouTrack before relying on it.

## Accepted-risk expiry

When an accepted risk on a linked finding is about to expire, the next sync adds a comment to the issue. When it
expires, the next sync applies `ReopenedCommand` with a comment. See "Accepted-risk expiry" in
[server.md](server.md).
