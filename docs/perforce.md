# Perforce

mrSecScan can track findings for a Perforce classic depot. This page covers the setup the owner uses: classic depots, mapped with a TeamCity client mapping, without Perforce streams and without Swarm. Streams and Swarm are outside this page.

TeamCity and Perforce were checked against the current JetBrains pages on 2026-12-20: [Perforce VCS roots](https://www.jetbrains.com/help/teamcity/perforce.html) and [predefined build parameters](https://www.jetbrains.com/help/teamcity/predefined-build-parameters.html). `%build.vcs.number%` is the VCS revision for the build. For Perforce that revision is a changelist number. `%teamcity.build.branch%` is the logical branch name TeamCity assigns when a branch specification is configured. A classic depot root that only maps `//depot/Product/MAIN/...` usually has no branch specification, so that parameter is not the depot path.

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

## Checked

- JetBrains TeamCity documentation for Perforce VCS roots, updated 2025-11-05, and predefined build parameters, updated 2026-03-08. `%build.vcs.number%` is the latest revision included in the build. For Perforce that is a changelist. Classic client mapping is the documented way to map `//depot/...` without streams.
- This repository has no Perforce server and no TeamCity server, so the depot-path matching and `--fail-on-new` gate are covered by automated tests, not by a live Perforce build.
