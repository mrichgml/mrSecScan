# Open source policy

mrSecScan must be fully open source and must not depend on proprietary libraries. This is a hard requirement from the project owner. Decision record: [ADR 0002](adr/0002-apache-2-licence.md).

## Rules

1. **mrSecScan licence:** Apache License 2.0.
2. **Linked or shipped code** (libraries, NuGet/Maven packages, frontend packages, anything inside our artefacts) must use a licence in [policy/allowed-licences.txt](../policy/allowed-licences.txt). Weak copyleft (MPL-2.0, EPL-2.0) needs an ADR. Strong copyleft and source-available licences (GPL, AGPL, SSPL, BUSL, Elastic) are forbidden here.
3. **Engines run as separate processes or containers** may use any OSI-approved licence, including GPL/LGPL. They are invoked, never linked, vendored or modified inside this repo. If we modify an engine, it lives in a separate fork under its own licence.
4. **Rules and data** must be under an open licence (CC0, CC-BY, public domain, OSI). Attribution requirements are recorded in `policy/approved-components.yaml` and surfaced in the product's About page and NOTICE.
5. **Commercial JetBrains products** are integrated only via public APIs and openly licensed SDKs. No proprietary JetBrains code is bundled.
6. **No "free tier" SaaS dependencies** in the core. Optional integrations must be off by default and replaceable.
7. **Every new component** is added to `policy/approved-components.yaml` with a verified licence and pinned version/digest before use.

## Enforcement

- CI workflow `dependency-check.yml` runs OSV-Scanner on every push and pull request: `src/` and `tests/` get the licence allowlist plus vulnerability check; `tools/` (separate-process engines) gets the vulnerability check only. `fixtures/` is intentionally vulnerable and not checked.
- From step 2 onward, mrSecScan scans itself and publishes its own SBOM with each release.
