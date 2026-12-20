# VEX export

VEX (Vulnerability Exploitability eXchange) tells customers and authorities which known vulnerabilities in your
dependencies actually affect your product. mrSecScan builds VEX documents from the triage decisions on
dependency-vulnerability findings (from OSV-Scanner). Design: [ADR 0013](adr/0013-vex-export.md).

## Get a document

```bash
# CycloneDX 1.6 VEX (default)
curl -H "X-Api-Key: $KEY" "https://mrsecscan.example.com/api/projects/$PROJECT/vex" -o vex.cdx.json
# CSAF 2.0, VEX profile
curl -H "X-Api-Key: $KEY" "https://mrsecscan.example.com/api/projects/$PROJECT/vex?format=csaf" -o vex.csaf.json
```

The product is the project at the commit of its latest default-branch scan. Each vulnerable package appears as a
component of that product. Every dependency-vulnerability finding of the project is included, whatever its state.

## How triage maps to VEX

You can add an optional `justification` to a triage request on a dependency finding to say *why* the product is
not affected: `{"state": "false_positive", "reason": "...", "justification": "code_not_reachable"}`.

| Triage state | Justification | CycloneDX `analysis` | CSAF status |
|---|---|---|---|
| `new`, `reopened` | — | `in_triage` | `under_investigation` |
| `confirmed` | — | `exploitable`, response `update` (fixed version known) or `can_not_fix` | `known_affected` + remediation `vendor_fix` or `none_available` |
| `false_positive` | none | `false_positive` | `known_not_affected` + impact statement (the reason) |
| `false_positive`, `wont_fix`, `accepted_risk` | given | `not_affected` + justification | `known_not_affected` + flag + impact statement |
| `wont_fix` | none | `exploitable`, response `will_not_fix` | `known_affected` + remediation `no_fix_planned` |
| `accepted_risk` | none | `exploitable`, response `will_not_fix` (detail gives the review date) | `known_affected` + remediation `no_fix_planned` |
| `fixed` | — | `resolved` | `fixed` |

Justifications are the CycloneDX 1.6 values. In CSAF they become flags:

| CycloneDX justification | CSAF flag |
|---|---|
| `code_not_present` | `vulnerable_code_not_present` |
| `code_not_reachable`, `requires_configuration`, `requires_dependency`, `requires_environment` | `vulnerable_code_not_in_execute_path` |
| `protected_by_compiler`, `protected_at_runtime` | `inline_mitigations_already_exist` |
| `protected_at_perimeter`, `protected_by_mitigating_control` | `vulnerable_code_cannot_be_controlled_by_adversary` |

The triage reason becomes the CycloneDX `detail` and the CSAF impact statement or remediation details, so write
it for a customer to read.

## CSAF details

- One `vulnerabilities` entry per vulnerability id. A CVE alias (from OSV) is used as `cve` when there is one;
  GHSA and other ids go in `ids`. A vulnerability that affects several packages lists each product-component pair.
- Publisher details come from configuration (section `MrSecScan:Vex`):

| Setting | Default | Meaning |
|---|---|---|
| `PublisherName` | placeholder | Your organisation's name. **Set this before sharing documents.** |
| `PublisherNamespace` | `https://example.invalid` | A URL that identifies your organisation. **Set this too.** |
| `PublisherCategory` | `vendor` | CSAF publisher category. |
| `TlpLabel` | `WHITE` | CSAF 2.0 TLP label for distribution. |

- Each export is a new document (`tracking.id` contains a timestamp, version 1). Publishing a CSAF provider
  directory with versioned, signed documents is part of step 4.

## Validation

CI checks the output of the API test and of the fixture smoke test with the CSAF validator library from
Secvisogram/BSI (schema, mandatory tests including the `csaf_vex` profile tests 6.1.27.x) and with the official
CycloneDX 1.6 schema (`tools/ci/vex-validator`).

The unit tests also validate CycloneDX VEX and CSAF VEX against the official JSON schemas vendored in
`tests/schemas`. A CSAF document with no vulnerabilities omits the `vulnerabilities` array, because the schema
requires at least one item when that array is present. A document with findings is still checked by the CSAF
profile validator in CI.
