# ADR 0013: VEX export in CycloneDX and CSAF from triage state

Status: Accepted 2026-12-19

## Context

The EU CRA (Annex I Part II) and customers expect manufacturers to say which known vulnerabilities in their
components affect a product. ADR 0003 chose CycloneDX for SBOM/VEX and CSAF for advisories. Triage already records
whether a dependency finding matters; it lacked a machine-readable "why not affected".

## Decision

- Export VEX on demand from `GET /api/projects/{id}/vex?format=cyclonedx|csaf`, built from the current triage
  state of the project's dependency-vulnerability findings. No new state machine: VEX is a view of triage.
- Add an optional `justification` (CycloneDX 1.6 `impactAnalysisJustification` values) to triage requests on
  dependency findings, allowed with `false_positive`, `wont_fix` and `accepted_risk`. With a justification, the
  statement is "not affected"; without one, `false_positive` is CycloneDX `false_positive` and `wont_fix` /
  `accepted_risk` are "affected, no fix planned". Justifications map to the closest CSAF flags (table in docs/vex.md).
  Scans and YouTrack state changes clear the justification.
- Store OSV aliases (CVE ids) and fixed versions on findings (migration `VexFields`), so CSAF can use `cve` and
  remediations can name the upgrade.
- CycloneDX 1.6 standalone VEX: components for the affected packages (bom-ref = purl) and one vulnerability entry
  per finding. CSAF 2.0 `csaf_vex`: the project is the product, packages are `default_component_of` it, statuses
  refer to the pairs, one vulnerability entry per id.
- CI validates both outputs: the Secvisogram CSAF validator library (Apache-2.0) and the CycloneDX JSON schema via
  cyclonedx-python-lib (Apache-2.0). Both run only in CI, as separate processes.
- OpenVEX (mentioned in docs/data-model.md) is not produced for now; CycloneDX and CSAF cover the CRA and BSI
  expectations.

## Consequences

- Documents are generated, not published: each export is a new CSAF document with version 1. Versioned,
  signed publication (CSAF provider metadata, ROLIE feed) belongs with advisories in step 4.
- The VEX product version is the commit of the latest default-branch scan, not a release version. Release
  tracking also comes in step 4.
- SAST findings are not in VEX; VEX is about known vulnerabilities in components.
