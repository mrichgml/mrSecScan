# ADR 0004: .NET 10 for CLI, server and portal; Kotlin for JetBrains plugins

**Status:** Accepted, 2026-12-19 (confirmed by project owner)

## Context
Primary users are .NET/JetBrains shops. Rider plugins are built on the IntelliJ Platform (Kotlin/JVM frontend, optional ReSharper C# backend). TeamCity plugins are JVM-based. YouTrack is integrated over REST.

## Decision
- CLI, server, worker and portal: C# on .NET 10 (LTS), ASP.NET Core, Blazor for UI, PostgreSQL.
- Rider and TeamCity plugins: Kotlin, using JetBrains' openly licensed plugin SDKs and templates.

## Consequences
Two languages in the repo (C# and Kotlin). Single-language server stack keeps contribution simpler. Open question: Blazor vs TypeScript SPA for the portal.
