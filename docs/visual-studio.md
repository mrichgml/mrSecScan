# Visual Studio extension

The extension shows mrSecScan findings in Visual Studio 2022 (17.14 or later) and Visual Studio 2026. Design and the
licence exception it needs: [ADR 0018](adr/0018-visual-studio-extension.md). Source: `plugins/visualstudio` (UI) and
`src/MrSecScan.VisualStudio.Core` (logic, unit tested).

## What it does

- **Error List**: every open finding is an Error List entry (critical and high as errors, medium as warnings, low and
  info as messages) with a squiggle in the file. Double-click to go to the line. The code column shows
  `engine:rule`, and the text shows severity, title, CWE and triage state.
- **mrSecScan tool window** (Extensions | mrSecScan | Show findings, docked with the Error List): findings list with
  severity and engine filters, details with fix guidance and CWE or OSV links, triage history, and triage. The
  filters apply to local SARIF results and to findings loaded from the server.
- **Sources**:
  - *Refresh from server*: open findings for the configured server project.
  - *Scan solution*: runs `mrsecscan scan` on the repository root and shows the SARIF result. If a server is
    configured, local results are matched by fingerprint, so they show the server's triage state and can be
    triaged. Duplicates that the server groups under another engine's finding are hidden (ADR 0014).
  - *Load SARIF...*: any SARIF 2.1.0 file, for example the `results` artifact of a CI run.
- **Triage**: confirmed, false positive, won't fix or accepted risk (with an expiry date), sent to the server and
  recorded in its audit trail. On a dependency finding, false positive, won't fix or accepted risk may also carry
  an optional VEX justification (`code_not_reachable` and the other CycloneDX values; see [vex.md](vex.md)). The
  justification is posted only for dependency findings. Only findings that the server knows can be triaged; fixed
  and reopened are set by scans only. Needs an API key with the `triager` role.
- Shows the linked YouTrack issue id when [YouTrack sync](youtrack.md) is on, and the commit or changelist that introduced the finding and the one that fixed it.

## Install

1. Get `MrSecScan.VisualStudio.vsix` from the `visual-studio-extension` artifact of a CI run (Actions, workflow
   *build*), or build it (below).
2. Close Visual Studio and double-click the `.vsix`, or use Extensions | Manage Extensions | Install from file
   where your version has it. Restart Visual Studio.

## Configure

Extensions | mrSecScan | **Edit settings** creates and opens `.mrsecscan/visualstudio.json` at the repository root.
From the solution folder the extension walks parents and takes the first folder that contains `.mrsecscan`, then
a file whose name is the `P4CONFIG` environment variable, then `.git` (a folder or a worktree file). If none of
those exist, the solution folder is the root. `P4CONFIG` holds a file name, not a path; a value with a path
separator is ignored. Commit the settings file so the team shares it:

```jsonc
{
  "serverUrl": "https://mrsecscan.example.com", // empty = local scans only
  "projectId": "3f6c…",                           // from GET /api/projects
  "allowHttp": false,                             // only for private networks; localhost is always allowed
  "cli": "mrsecscan",                             // path to the CLI, or the name on PATH
  "engines": ["roslyn", "opengrep"]               // optional, for local scans
}
```

Extensions | mrSecScan | **Set API key...** saves the key in the Windows Credential Manager for your Windows user,
under `mrSecScan:<server origin>`. It is never written to the repository. The prompt shows the key as you type, so
paste it when nobody is watching your screen. Without a saved key the extension uses the `MRSECSCAN_API_KEY`
environment variable, like the CLI. Leave the prompt empty to remove a saved key.

Paths in findings are relative to the repository root found above, so scan from that same root on the server side
too (as the TeamCity meta-runner does). A solution that lives in a subfolder still uses the discovered root.

Local scans need the `mrsecscan` CLI and the engines for your languages installed on the machine. The scan log is
in the *mrSecScan* pane of the Output window.

## Build

On Windows with Visual Studio 2022 17.14+ or 2026 and the *Visual Studio extension development* workload:

```powershell
msbuild plugins/visualstudio/MrSecScan.VisualStudio/MrSecScan.VisualStudio.csproj /restore /p:Configuration=Release
# VSIX in plugins/visualstudio/MrSecScan.VisualStudio/bin/Release/
```

Or open `plugins/visualstudio/MrSecScan.VisualStudio.slnx` and press F5 to start an experimental instance.

On Linux or macOS the extension compiles but no VSIX is made (the packaging targets need Windows):

```bash
dotnet build plugins/visualstudio/MrSecScan.VisualStudio -p:EnableWindowsTargeting=true
dotnet test tests/MrSecScan.VisualStudio.Core.Tests
```

## Known limits

- Not on the Visual Studio Marketplace yet, and the VSIX is not signed.
- Error List entries do not move when you edit the file; refresh or scan again.
