# ADR 0012: Rider plugin as an IntelliJ Platform front-end plugin

Status: Accepted 2026-12-19

## Context

Step 3 needs findings, triage and fix guidance inside Rider. Rider plugins can have two halves: an IntelliJ Platform
front end (Kotlin/Java) and a ReSharper back end (C#) that sees the code model. ADR 0004 chose Kotlin for the
JetBrains plugins. mrSecScan's analysis happens in the engines and the server, so the IDE only has to show results.

## Decision

- Front end only, in Kotlin, under `plugins/rider`, built with the IntelliJ Platform Gradle Plugin 2.x.
- `plugin.xml` depends only on `com.intellij.modules.platform`. No Rider-only or ReSharper APIs are used, so the same
  plugin also runs in IntelliJ IDEA (Java) and CLion (C++).
- Editor marks use the editor markup model (gutter icon, error stripe, tooltip), not an annotator, because Rider's
  C# and C++ files are highlighted by the ReSharper back end, where front-end annotators do not run.
- Two sources of findings: the server API (open findings for the configured project), and a local scan that runs
  the `mrsecscan` CLI and reads its SARIF. A local scan is matched with the server by fingerprint, so triage state
  and the finding id come from the server.
- Triage goes to `POST /api/findings/{id}/triage`, so the server's audit trail and rules stay the single source.
  The plugin checks the same rules first to give a clear message.
- The API key is kept in the IDE password safe (OS keychain), never in `.idea`. https is required except for
  localhost or when the user ticks "Allow plain http", as for the CLI.
- Code that does not need the IDE (SARIF reader, server client, triage rules, fix guidance, merge) lives in a plain
  Kotlin module, `plugins/rider/core`, with unit tests that run without the Rider SDK.
- Built against Rider 2026.2.5 with `since-build` 262; the platform needs Java 25 to build. Gson and the Kotlin
  standard library come from the IDE and are not bundled.

## Consequences

- No ReSharper back end to build or ship. If a later feature needs the C# code model (for example quick fixes that
  rewrite code), add a back-end part then, in a new ADR.
- The plugin's own code and its bundled libraries are Apache-2.0. Building it downloads the Rider SDK, which is a
  JetBrains product under its own licence, in the same way that using Rider does; nothing from it is redistributed.
  The plugin only calls APIs from the open source IntelliJ Platform.
- IDE UI tests are not automated yet: the IntelliJ test framework needs a Rider solution host when the target is
  Rider. CI runs the unit tests, builds the plugin, checks its structure and runs the JetBrains Plugin Verifier.
- Not yet on JetBrains Marketplace; users install the zip from CI artifacts or a GitHub release.
