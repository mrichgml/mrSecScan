# ADR 0005: Roslyn .NET security analyzers for C#; defer Security Code Scan

**Status:** Accepted, 2026-12-19 (agent decision within the agreed plan; owner may revisit)

## Context
docs/engines.md listed Roslyn .NET analyzers and Security Code Scan (SCS) as C# candidates. SCS (LGPL-3.0) has had no release since 2022 and its repository saw its last push around late 2025. The .NET SDK ships Microsoft.CodeAnalysis.NetAnalyzers (MIT), which includes CA3xxx taint-analysis rules (SQL, command, path, XSS, LDAP, XPath injection, open redirect) and CA5xxx crypto/TLS/XML rules. These are maintained with every SDK release.

## Decision
- Use the SDK's built-in analyzers with `AnalysisModeSecurity=All`, reading the compiler SARIF error log. No extra packages are added to the scanned project.
- Do not adopt SCS now. Re-evaluate if it becomes active again.
- Fill detection gaps (see `fixtures/csharp/expected.json` `knownMisses`) with Opengrep rules.

## Consequences
- The engine performs a real `dotnet build` of the scanned code. MSBuild in that code runs, so untrusted repos must be scanned in a disposable container. The scanned project must restore and build.
- Taint rules only recognise web inputs (ASP.NET) as sources, not console or file input.
