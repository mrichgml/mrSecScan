# ADR 0009: TeamCity integration through service messages and a meta-runner

**Status:** Accepted, 2026-12-19 (agent decision within the agreed plan; owner may revisit)

## Context
The owner wants mrSecScan to work inside TeamCity. A native TeamCity plugin compiles against JetBrains' TeamCity Open API (`server-api`, `agent-api`). The licence of those API artifacts is not stated in the plugin development documentation, and TeamCity itself is proprietary. mrSecScan must not depend on proprietary libraries (ADR 0002). TeamCity also offers service messages: lines printed to the build log that report inspections, statistics, build problems and artifacts without any library.

## Decision
- The CLI prints TeamCity service messages (`--teamcity`). This is automatic when `TEAMCITY_VERSION` is set. It reports:
  - findings as Code Inspection results;
  - counts as build statistics;
  - gate failures as build problems with stable identities;
  - SARIF and SBOM files as artifacts.
- A meta-runner (`deploy/teamcity/mrSecScan_Scan.xml`) packages a Command Line step that runs in the scanner image (ADR 0008) and uploads to the server. A Kotlin DSL example is provided for settings kept in version control.
- A native plugin (written in Kotlin per ADR 0004) is deferred. Before starting it, confirm that the TeamCity Open API artifacts may be used by an Apache-2.0 project; JetBrains' own open source plugins suggest they can, but this needs checking. Record the answer in a new ADR.

## Consequences
- Works on TeamCity On-Premises and Cloud with no server-side installation beyond uploading the meta-runner.
- No custom UI in TeamCity: settings live in the meta-runner parameters, and results use TeamCity's built-in Code Inspection and statistics views.
- Not yet tested against a live TeamCity server from the agent sandbox. CI checks the meta-runner script in the scanner image and unit tests check the service message format. The owner should try it on a real TeamCity before step 3.
