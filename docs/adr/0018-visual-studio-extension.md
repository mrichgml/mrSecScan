# ADR 0018: Visual Studio extension with the VisualStudio.Extensibility SDK (licence exception)

Status: Accepted 2026-12-20

## Context

The owner asked for a Visual Studio extension next to the Rider plugin (ADR 0012). Every way to extend Visual Studio
goes through Microsoft's SDK packages (`Microsoft.VisualStudio.Extensibility*`, `Microsoft.VisualStudio.Sdk.Build`,
`Microsoft.VSSDK.BuildTools`). They are free but proprietary: "Microsoft Visual Studio Add-ons and Extensions"
licence terms, which allow use only with Visual Studio and VS Code and forbid reverse engineering. That breaks the
project's open source rule (ADR 0002, docs/open-source-policy.md). On 2026-12-20 the owner chose, on a decision card,
to allow the SDK as a single, documented exception.

## Decision

- Build the extension with the out-of-process **VisualStudio.Extensibility** model: SDK project
  `Microsoft.VisualStudio.Sdk.Build/18.11.1098`, target `vs17_14` (runs on .NET 8, installs in Visual Studio 2022
  17.14 and later, including Visual Studio 2026). Source: `plugins/visualstudio`.
- The Microsoft SDK is the **only** non-open-source component allowed, and only in `plugins/visualstudio`. It is
  listed in `policy/approved-components.yaml` with `exception: ADR 0018`. Nothing else in the repository may
  reference it.
- All logic that does not need Visual Studio lives in `src/MrSecScan.VisualStudio.Core` (Apache-2.0, no package
  references, net8.0). It stays under the normal licence allowlist check and its tests run on Linux in the main
  build. The extension project is a thin UI layer over it.
- Same behaviour as the Rider plugin: findings from the server, a local `mrsecscan scan`, or any SARIF file; local
  results matched with the server by fingerprint; triage sent to `POST /api/findings/{id}/triage` after the same
  client-side checks; https required except localhost or `allowHttp`.
- Findings appear in the **Error List** through the diagnostics API (squiggles in open files; double-click opens the
  file at the line) and in a **tool window** (Remote UI) with details, fix guidance, history and triage.
- Settings live in `.mrsecscan/visualstudio.json` at the repository root so a team can share them. The API key is
  kept in the Windows Credential Manager per user and server origin, with `MRSECSCAN_API_KEY` as fallback; it is
  never written to the repository.
- CI builds the VSIX on a Windows runner with MSBuild and checks its contents. The extension's NuGet lock file gets a
  vulnerability check (no licence allowlist, because of the exception).

## Consequences

- The VSIX contains three Microsoft assemblies under the Add-ons and Extensions terms
  (`Microsoft.VisualStudio.Extensibility`, `.Framework`, `.Contracts`); the SDK build includes them by default. The
  terms say they may be used only with Visual Studio and must not be shared as a stand-alone offering. The VSIX is
  only useful inside Visual Studio, so we distribute it only as a Visual Studio extension (CI artifact now,
  Visual Studio Marketplace later). Anyone who repackages mrSecScan must leave the VSIX out or keep it as a
  separate Visual Studio extension. The other bundled libraries (Microsoft.Extensions.DependencyInjection,
  Microsoft.VisualStudio.Threading and similar) are MIT.
- The SDK's terms allow Microsoft to collect usage data through Visual Studio. The extension itself sends nothing
  except its calls to the configured mrSecScan server.
- People who need a fully open source toolchain can use the CLI, the Rider plugin or the server UI instead; none of
  them depend on the exception.
- No UI automation: the extension can only be run inside Visual Studio on Windows. The owner tests it by hand; the
  core library carries the unit tests.
- Some APIs used are marked preview by Microsoft (Output window). If they change, only the extension project is
  affected.
