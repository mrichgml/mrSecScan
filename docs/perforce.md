# Perforce

mrSecScan can track findings for a Perforce classic depot. This page covers the setup the owner uses: classic depots, mapped with a TeamCity client mapping, without Perforce streams and without Swarm. Streams and Swarm are outside this page.

TeamCity and Perforce were checked against the current JetBrains pages on 2026-12-20: [Perforce VCS roots](https://www.jetbrains.com/help/teamcity/perforce.html), [predefined build parameters](https://www.jetbrains.com/help/teamcity/predefined-build-parameters.html), [personal builds](https://www.jetbrains.com/help/teamcity/personal-build.html) (updated 2026-04-02), [Perforce shelved files](https://www.jetbrains.com/help/teamcity/integrating-teamcity-with-perforce.html) (updated 2026-10-16) and the [Perforce Shelve Trigger](https://www.jetbrains.com/help/teamcity/perforce-shelve-trigger.html) (updated 2026-10-27). `%build.vcs.number%` is the VCS revision for the build. For Perforce that revision is a changelist number. `%teamcity.build.branch%` is the logical branch name TeamCity assigns when a branch specification is configured. A classic depot root that only maps `//depot/Product/MAIN/...` usually has no branch specification, so that parameter is not the depot path. A personal build of shelved files exposes the shelved changelist as `vcsRoot.<VCS root external id>.shelvedChangelist`, or as `vcsRoot.1.shelvedChangelist` when the root id is not needed.

## What to send the server

| Value | Use |
|---|---|
| Branch | The depot path of that build configuration, for example `//depot/Product/MAIN`. One TeamCity build configuration per depot path. |
| Commit | `%build.vcs.number%`, the changelist TeamCity checked out. |

Create the mrSecScan project with the same depot path as its default branch:

```
POST /api/projects
{ "name": "Product", "defaultBranch": "//depot/Product/MAIN" }
```

The first upload also creates the project, but the default branch is then `main`. Create the project first, or the mainline scans will not mark findings fixed.

Only uploads whose branch matches the project's default branch mark missing findings as fixed and reopen findings that come back. A scan of `//depot/Product/DEV` adds new findings and does not close findings on `//depot/Product/MAIN`.

The server treats these as the same depot path:

- `//depot/Product/MAIN`
- `//depot/Product/MAIN/`
- `//depot/Product/MAIN/...`

Matching is case-sensitive, the same way a Perforce server on Linux stores depot paths. Branch and depot path names can be up to 1024 characters.

## TeamCity

Use the meta-runner in [teamcity.md](teamcity.md). On each build configuration that scans a classic depot, set **Branch or depot path** (`mrsecscan.branch`) to that configuration's depot path, for example `//depot/Product/MAIN`. Leave the default `%teamcity.build.branch%` for Git. Do not leave the default on a classic Perforce root: the server would store TeamCity's logical name, which will not match `//depot/Product/MAIN`.

The step sends `--commit "%build.vcs.number%"`. That value is the changelist. With more than one VCS root, use the revision parameter of the Perforce root instead of the unqualified `%build.vcs.number%`.

To fail a build only when the upload creates new findings, set **Fail build on new findings** (`mrsecscan.failOnNew`). The step then runs:

```
mrsecscan upload mrsecscan.sarif --sbom mrsecscan.cdx.json \
  --server https://mrsecscan.example.org --project Product \
  --branch "//depot/Product/MAIN" --commit "%build.vcs.number%" \
  --fail-on-new high --teamcity
```

`--fail-on-new` exits 1 only when this upload creates findings at or above that severity. Findings already stored for the project do not fail it. A reopened finding is not new. With `--teamcity`, the CLI prints a TeamCity build problem such as `mrSecScan: 1 new finding(s) at or above high severity.`

`scan --fail-on` still fails when any finding in the current scan is at or above the severity, including findings the server already knows. Use `--fail-on-new` when the gate should apply only to findings this changelist introduced.

Each finding records the commit or changelist that introduced it and, once a default-branch scan no longer reports it, the commit or changelist that fixed it. Both values are on the finding in the API (`introducedCommit`, `fixedCommit`), in the evidence pack, on the staff finding page, and in the Rider and Visual Studio details. A later scan that reopens the finding clears the fixed changelist. The introducing changelist stays the one that first recorded the finding.

## Shelved changelists

A TeamCity personal build can unshelve a changelist and scan it before submit. On the Perforce build configuration, set **Shelved changelist** (`mrsecscan.shelvedChangelist`) to `%vcsRoot.1.shelvedChangelist%`, or to `%vcsRoot.<external id>.shelvedChangelist%` when the configuration has more than one VCS root. Leave the parameter empty on a normal build. Several changelists can be comma-separated, which is what TeamCity accepts for a personal build.

When that parameter is set, the step:

1. Scans the unshelved sources. It does not fail the scan because the depot already has findings.
2. Uploads the scan as branch `shelf/<CL>` with `--commit` set to the shelved changelist, not to `%build.vcs.number%` (that value is the changelist the shelf was applied on).
3. Reports only findings that are new. A finding is new when the project has never stored it, or when a scan already marked it fixed. Findings the project already knows, including triaged ones, are left out of the Code Inspection tab.
4. Fails the build only when a new finding is at or above **Fail build on new findings**, or at or above **Fail build at severity** when the new-finding gate is `none`.

A `shelf/<CL>` upload stores the scan and its SARIF. It does not create, refresh, fix or reopen findings, and it does not change the component inventory. A shelf scan therefore cannot close findings on `//depot/Product/MAIN`, even if a project default branch was set to that shelf name by mistake. The shelf build needs a server URL. Without one, the step fails, because the server is what decides which findings are new.

When the change is submitted, the normal depot scan records any finding the shelf introduced. That submitted changelist is the introducing changelist.

## Checked

- JetBrains TeamCity documentation for Perforce VCS roots, updated 2025-11-05, and predefined build parameters, updated 2026-03-08. `%build.vcs.number%` is the latest revision included in the build. For Perforce that is a changelist. Classic client mapping is the documented way to map `//depot/...` without streams.
- Personal builds, updated 2026-04-02: a Perforce configuration can run a personal build on a shelved changelist id. The Perforce integration page, updated 2026-10-16, and the Shelve Trigger page, updated 2026-10-27, document `vcsRoot.<external id>.shelvedChangelist` and `vcsRoot.1.shelvedChangelist`. The trigger needs Perforce 2018.2 or later.
- This repository has no Perforce server and no TeamCity server, so the depot-path matching, the shelf preview and the `--fail-on-new` gate are covered by automated tests, not by a live Perforce build.
