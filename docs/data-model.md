# Findings data model

Status: **draft for review** (step 1). The canonical JSON Schema is [schemas/finding.schema.json](../schemas/finding.schema.json).

## Formats at the boundaries

| Data | Exchange format | Why |
|---|---|---|
| Code findings (SAST) | SARIF 2.1.0 | OASIS standard; output by most engines; read by IDEs and CI tools. Tests validate the writer and fixture SARIF against the official schema in `tests/schemas` |
| SBOM | CycloneDX 1.6 JSON (primary), SPDX 2.3 export | CycloneDX covers SBOM + VEX + services; SPDX required by some customers and BSI TR-03183. The CLI writes either format (`--sbom-format`). When a lock file or a Maven or Gradle tree was read, CycloneDX includes `dependencies` and SPDX includes `DEPENDS_ON`. The server stores CycloneDX and can download SPDX with `?format=spdx`. Tests validate both against the official schemas. SPDX 3.0 is not written yet. See [sbom.md](sbom.md) |
| Exploitability | CycloneDX VEX and OpenVEX | States whether a vulnerable component actually affects the product |
| Published advisories | CSAF 2.0 | Machine-readable advisories expected by CRA/NIS2 regulators and customers |
| Licences | SPDX licence expressions | Unambiguous identifiers |

Internally the server stores normalised records (below) and keeps the original SARIF/SBOM files in object storage for audit.

## Core entities

```
Organisation ─┬─ Project ─┬─ Branch ─── Scan ─┬─ Finding occurrence
              │           │                    └─ SBOM ─── Component ─┬─ Vulnerability match
              │           └─ Finding (identity, triage state)          └─ Licence result
              ├─ Policy
              └─ Disclosure report (from portal)
```

| Entity | Key fields |
|---|---|
| Project | id, name, repo URL, languages, YouTrack project, TeamCity build config IDs, CRA product class |
| Scan | id, project, branch, commit, started/finished, tool versions, trigger (CI/IDE/manual) |
| Finding | id, fingerprint, kind (`sast` \| `dependency_vuln` \| `licence`), rule/CVE, CWE, severity, state, first/last seen, introducing and fixing commit or changelist, YouTrack issue ID |
| Occurrence | finding id, scan id, file, line range, snippet hash, engine |
| Component | purl, name, version, ecosystem, licences (SPDX), hashes, direct/transitive, supplier |
| Vulnerability match | component, advisory IDs (CVE/GHSA/OSV), CVSS, EPSS, KEV flag, fixed versions, VEX status |
| Triage event | finding id, from/to state, actor, reason, timestamp (append-only) |
| Disclosure report | tracking ID, reporter contact, description, affected product, status, CRA clock timestamps, linked findings |

## Severity

Engines use different scales. mrSecScan maps all of them onto one scale: `critical`, `high`, `medium`, `low`, `info`.

- Dependency vulnerabilities: CVSS base score bands (9.0+ critical, 7.0+ high, 4.0+ medium, else low), raised one level if in CISA KEV.
- SAST: each adapter maps engine severity plus CWE to the scale; mapping tables live with the adapter and are unit-tested.
- Licences: policy decides (`forbidden` = high, `restricted` = medium, `unknown` = medium, `allowed` = none).

## Finding identity (fingerprinting)

A finding keeps its identity across scans if its fingerprint matches.

- **SAST:** `sha256(rule_id + logical_location + relative_path + normalised_snippet_hash)`. The relative path uses forward slashes, so Windows and Linux scans of the same file match. The normalised snippet strips whitespace and comments, so reformatting doesn't create new findings. If the logical location is unavailable, fall back to path + snippet. A finding moved to a new file is matched by snippet hash within the same project (*fuzzy match*, flagged for confirmation).
- **Dependency vulnerability:** `sha256("v1|dep|" + manifest_path + "|" + purl_without_version + "|" + advisory_id)` (implemented). Upgrading the component to a fixed version closes it; upgrading to another vulnerable version keeps the same finding.
- **Licence:** `sha256(project + purl + licence_expression)`.

## Triage states

`new` → `confirmed` | `false_positive` | `accepted_risk` | `wont_fix` → `fixed` (set automatically when no longer seen), with `reopened` if a fixed finding returns. `accepted_risk` requires an expiry date. All changes are triage events.

For dependency vulnerabilities the state maps to VEX (CycloneDX and CSAF); the full table is in [vex.md](vex.md).

## YouTrack mapping (draft)

| mrSecScan | YouTrack |
|---|---|
| Finding | Issue (one per finding, or one per rule per project when grouping is on) |
| Severity | Priority field |
| State | State field via configurable mapping |
| Fingerprint | Custom field `mrSecScan ID`, used for deduplication |
| Link | Issue description links back to the portal |
