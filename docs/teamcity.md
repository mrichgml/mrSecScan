# TeamCity integration

mrSecScan reports to TeamCity through [service messages](https://www.jetbrains.com/help/teamcity/service-messages.html) printed by the CLI. TeamCity understands them without any plugin, so this works on TeamCity On-Premises and TeamCity Cloud. Decision record: [ADR 0009](adr/0009-teamcity-integration.md).

## What you get in a build

| Where in TeamCity | What mrSecScan reports |
|---|---|
| **Code Inspection** tab | Every finding, grouped by engine and rule, with file and line. Critical/high show as errors, medium as warnings, low as weak warnings |
| **Build problems** | "mrSecScan: N finding(s) at or above high severity" when `--fail-on` is reached; "mrSecScan: N new finding(s) at or above high severity" when upload `--fail-on-new` is reached; "incomplete results" when `--strict` trips; upload failures |
| **Statistics** (build parameters and custom charts) | `mrsecscan.findings.total`, `.critical`, `.high`, `.medium`, `.low`, `.info`, `.sast`, `.dependency`, `.licence`, `mrsecscan.components`; after upload `mrsecscan.upload.new`, `.fixed`, `.reopened`, `mrsecscan.open.total` |
| **Artifacts** | `mrsecscan.sarif` and the CycloneDX SBOM |
| **Build status text** | After upload: "mrSecScan: 3 new, 1 fixed, 0 reopened" |

The CLI switches this output on by itself inside TeamCity (it sees `TEAMCITY_VERSION`). Use `--no-teamcity` to turn it off, or `--teamcity` to force it elsewhere.

## Option 1: meta-runner (no code)

1. Build the scanner image you need (`deploy/docker/scanner.Dockerfile`) and push it to a registry your agents can pull from. The default build is the all-in-one image `mrsecscan-scanner`. Pass `--target scanner-cpp`, `scanner-dotnet`, `scanner-java`, `scanner-rust` or `scanner-base` for a slim image. See [deployment.md](deployment.md).
2. In TeamCity: **Project settings → Meta-Runners → Upload Meta-Runner** and choose [`deploy/teamcity/mrSecScan_Scan.xml`](../deploy/teamcity/mrSecScan_Scan.xml).
3. Add a build step of type **mrSecScan: scan**. Set **Scanner image** to the image the agent should pull, and set **Scanner image flavour** to the matching name (`all`, `cpp`, `dotnet`, `java`, `rust` or `base`). The step pulls the image named in **Scanner image**; the flavour is the label for that choice. Also set the severity that fails the build, and optionally the server URL, project and API key (a password parameter). **Branch or depot path** defaults to `%teamcity.build.branch%`. On a classic Perforce depot, set it to the depot path, for example `//depot/Product/MAIN` (see [perforce.md](perforce.md)). **Fail build on new findings** stays `none` unless the build should fail only when the upload creates new findings at or above that severity.

The step runs inside the scanner image with TeamCity's container wrapper, so agents need Docker or Podman. The step:

- scans the checkout;
- reports findings, statistics and artifacts;
- uploads the results to the server, if configured, even when the severity gate fails, so the server keeps a complete history;
- then fails the build if the gate was reached.

## Option 2: Kotlin DSL

[`deploy/teamcity/settings.kts.example`](../deploy/teamcity/settings.kts.example) shows the same step as a plain `script` step with `dockerImage`, for projects that keep their settings in version control.

## Option 3: agents with the engines installed

If your agents have the engines installed (see the README), run the CLI directly in a Command Line step:

```
mrsecscan scan . -o mrsecscan.sarif --sbom mrsecscan.cdx.json --fail-on high
```

## Notes

- Finding paths are relative to the scanned directory and use forward slashes, including on Windows. Backslashes, drive letters and `file:` URIs from the engines are normalised before fingerprinting, so a Windows scan and a Linux scan of the same repository produce the same finding ids. Scan the checkout root (the default), so the Code Inspection tab links to the right files.
- On Windows the CLI finds engines with `PATHEXT`, so `cppcheck.exe` and `mvn.cmd` on `PATH` count as installed.
- A cppcheck that cannot load `std.cfg` is skipped and the next copy on `PATH` is used. Strawberry Perl ships such a build: `cppcheck --version` succeeds, and a scan then exits with `Failed to load library configuration file 'std.cfg'`. Install the official Cppcheck Windows package and put its directory ahead of Strawberry on `PATH`.
- The scanner image runs as uid 1654. If the step cannot write to the checkout directory, add `--user=<agent uid>` under the step's **Additional run arguments**.
- Branches: the server only marks findings fixed for uploads on the project's default branch (`docs/server.md`). The step sends `mrsecscan.branch`, which defaults to `%teamcity.build.branch%`, so make sure the project's default branch on the server matches that value.
- Perforce classic depots: `%teamcity.build.branch%` is not the depot path. Set `mrsecscan.branch` to the depot path, for example `//depot/Product/MAIN`, and create the server project with that path as its default branch. The commit sent to the server is `%build.vcs.number%`, the changelist. See [perforce.md](perforce.md).
- Pull request builds: give them `--branch` values other than the default branch (the default), so they never close findings on main.
- `--fail-on-new` on upload fails only when that upload creates new findings at or above the severity. Findings already on the server do not fail it. The meta-runner parameter is `mrsecscan.failOnNew`.
- Shelved changelists: on a Perforce personal build, set **Shelved changelist** to the TeamCity shelved-changelist parameter. The step uploads the scan as `shelf/<CL>` and reports only new findings. See [perforce.md](perforce.md).
- Exit codes: 1 means the gate failed, 2 a usage error and 3 an upload failure. All of them fail the step.

## Not done yet

- A native TeamCity plugin with its own runner settings page, report tab and server-side quality-gate settings. This is deferred until the licence of the TeamCity plugin API is confirmed (ADR 0009).
- A link from the build to the finding list in the portal (step 4).
