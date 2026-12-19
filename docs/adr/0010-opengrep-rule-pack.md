# ADR 0010: Opengrep with an own rule pack for gaps in the other engines

**Status:** Accepted, 2026-12-19 (agent decision within the agreed plan; owner may revisit)

## Context
The C# fixture had five planted defects the Roslyn analyzers miss:
- a certificate-validation callback that returns true;
- XXE through XmlUrlResolver;
- command injection and path traversal from console input;
- an open redirect.

Secrets in code (passwords, keys, tokens) were not covered for any language. docs/engines.md already named Opengrep (LGPL-2.1, a fork of Semgrep CE 1.100) as the shared rule layer. Semgrep's registry rules are under the Semgrep Rules License, which restricts use and is not open source.

## Decision
- Add an Opengrep engine adapter. It runs Opengrep as a separate process with `--json` and reads CWE and severity from rule metadata.
- Write our own rule pack in `rules/opengrep`, licensed Apache-2.0. We never copy Semgrep Registry rules. Every rule has a CWE, an mrSecScan severity and a test file, and CI runs `opengrep test`.
- Ship the rules with the CLI (copied to the output directory) and in the scanner image. `MRSECSCAN_OPENGREP_RULES` points to another rule directory.
- Pin Opengrep v2.2.0 (the static Linux binary from GitHub releases) in CI and in the scanner image.

## Consequences
- All five C# known misses are now detected. Secrets detection covers C#, Java, C++ and any text file.
- Pattern rules can produce false positives (for example SQL concatenation with constant values). Triage on the server handles these, and rule tests include `ok:` cases.
- The Opengrep binary is not yet checked against a pinned SHA-256 or its cosign signature. Add this when images are published.
- Opengrep, like Semgrep, skips paths in its default ignore list (for example test directories). Scanned repositories can add a `.semgrepignore` file to change this.
