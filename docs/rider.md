# Rider plugin

The plugin shows mrSecScan findings in Rider (and in IntelliJ IDEA or CLion, since it uses only IntelliJ Platform
APIs). Design: [ADR 0012](adr/0012-rider-plugin.md). Source: `plugins/rider`.

## What it does

- **mrSecScan tool window** (bottom): findings table sorted by severity, severity and engine filters, a details pane
  with fix guidance and CWE or advisory links, and a toolbar. The filters apply to local SARIF results and to
  findings loaded from the server.
- **Editor marks**: a gutter icon and an error-stripe mark on each line with an open finding. Hover for details;
  click the icon to select the finding in the tool window.
- **Sources**:
  - *Refresh from server* (Tools | mrSecScan, or the tool window): open findings for the configured server project.
  - *Scan project locally*: runs `mrsecscan scan` on the project folder and shows the SARIF result. If a server is
    configured, local results are matched by fingerprint so they show the server's triage state and can be triaged.
  - *Load SARIF file*: any SARIF 2.1.0 file, for example a CI artifact.
- **Triage**: confirm, false positive, won't fix or accepted risk (with expiry), sent to the server and recorded in
  its audit trail. On a dependency finding, false positive, won't fix or accepted risk may also carry an optional
  VEX justification (`code_not_reachable` and the other CycloneDX values; see [vex.md](vex.md)). The justification is
  posted only for dependency findings. Only findings that the server knows can be triaged. Fixed and reopened are
  set by scans only.
- Shows the linked YouTrack issue id when [YouTrack sync](youtrack.md) is on, and the commit or changelist that introduced the finding and the one that fixed it.

## Install

1. Get `mrsecscan-rider-<version>.zip` from the `rider-plugin` artifact of a CI run (Actions → build), or build it
   (below).
2. Rider: Settings | Plugins | ⚙ | Install Plugin from Disk… → choose the zip → restart.

Needs Rider 2026.2 or newer.

## Configure

Settings | Tools | mrSecScan (stored per project in `.idea/mrsecscan.xml`, so it can be shared with the team):

| Setting | Meaning |
|---|---|
| Server URL | For example `https://mrsecscan.example.com`. Empty means local scans only. |
| Project id | The server project's id, from `GET /api/projects` or *Test Connection*. |
| API key | Stored in the IDE password safe (OS keychain), not in the project. |
| Allow plain http | Only for private networks such as Docker Compose; localhost is always allowed. |
| mrsecscan CLI | Path to the CLI, or `mrsecscan` if it is on PATH. Local scans need the engines installed, or use the scanner image in CI instead. |
| Engines | Optional comma-separated list, for example `cppcheck,opengrep`. |

Paths in findings are relative to the repository root. From the Rider project folder, the plugin walks parents
and takes the first folder that contains `.mrsecscan`, then a file whose name is the `P4CONFIG` environment
variable, then `.git` (a folder or a worktree file). If none of those exist, the project folder is the root.
`P4CONFIG` holds a file name, not a path; a value with a path separator is ignored. The server project should
still be scanned from that same root, as the TeamCity meta-runner does. A Rider project opened in a subfolder
uses the discovered root for local scans, SARIF paths and opening a finding.

## Build

```bash
cd plugins/rider
./gradlew :core:test buildPlugin    # zip in build/distributions
./gradlew verifyPlugin              # JetBrains Plugin Verifier against the target Rider build
./gradlew runIde                    # start a sandbox Rider with the plugin
```

Needs JDK 25 (the IntelliJ Platform 2026.2+ requirement). The first build downloads the Rider SDK (about 3 GB,
15 GB unpacked) from JetBrains. Versions are in `gradle.properties`.
