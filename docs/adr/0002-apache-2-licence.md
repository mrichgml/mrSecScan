# ADR 0002: Apache 2.0 licence and open-source-only dependencies

**Status:** Accepted (open-source-only is an owner requirement; the choice of Apache 2.0 is proposed pending owner confirmation)

## Context
The owner requires mrSecScan to be open source and to use no proprietary libraries.

## Decision
- mrSecScan is licensed under Apache License 2.0 (permissive, explicit patent grant, widely accepted by companies).
- Code linked into mrSecScan must use licences compatible with Apache 2.0 (permissive: MIT, BSD, Apache-2.0, ISC, etc.).
- Copyleft tools (GPL, LGPL) may be used only as separate processes or containers, never linked or vendored into mrSecScan source.
- Rule packs and data sets must be under open licences (OSI or open data such as CC0 / CC-BY-4.0). Non-open rule licences (for example the Semgrep Rules License) are excluded.
- Integration with commercial products (YouTrack, TeamCity, Rider) only through public APIs and openly licensed SDKs.
- CI enforces the policy in `policy/licence-policy.yaml`.

## Consequences
Contributors need a Developer Certificate of Origin sign-off (see CONTRIBUTING.md). Some best-in-class options (CodeQL, Semgrep Pro rules, commercial vulnerability feeds) are unavailable by design.
