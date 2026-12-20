# ADR 0019: FSharpLint for F# SAST

**Status:** Accepted, 2026-12-20 (agent decision within the agreed plan; owner may revisit)

## Context
F# is a "nice to have" language in the owner requirements. docs/engines.md listed FSharpLint and the F# Analyzers SDK, both MIT. F# Analyzers SDK is a framework for writing analyzers, not a security rule pack. FSharpLint 0.27.2 is MIT (verified 2026-12-20 against the tagged LICENSE file and NuGet `licenseExpression`). It was GPL until 2017. The console tool emits text or MSBuild warnings; a SARIF output pull request is still open. Opengrep and Semgrep do not list F# as a supported language, so the existing rule pack cannot cover F# injection patterns. Roslyn .NET analyzers apply to C#, not F#.

## Decision
- Add an FSharpLint adapter (`src/MrSecScan.Engines.FSharp`) that discovers F# solutions, projects or loose source files, runs `dotnet-fsharplint --format msbuild lint`, and maps defect, exception-handling, partial-function and sync-over-async rules to SARIF with CWEs.
- Pin `dotnet-fsharplint` 0.27.2 in CI, the scanner image and `tools/install-fsharp-engine.sh`. Record the NuGet package SHA-512 in `policy/approved-components.yaml`.
- Ship a lint config derived from FSharpLint's default (MIT) with `noPartialFunctions` enabled, so `List.head` and similar partial functions are reported.
- Drop style, naming and formatting warnings.
- Do not adopt F# Analyzers SDK now. Do not write Opengrep F# rules until the engine supports the language.

## Consequences
- Scanning an F# project restores and compiles it. Untrusted repositories need a disposable environment, as with the Roslyn and Clippy builds.
- Coverage is thinner than C# or Java SAST: FSharpLint does not do taint analysis for command injection, SQL or path traversal. That remains a known gap.
- FSharpLint's MSBuild format sometimes leaves the message empty (seen for FL0016); the adapter substitutes a fallback description.
