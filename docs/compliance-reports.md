# Compliance reports

Three reports per project, from the API (API key, viewer role) or the staff pages (`/staff/projects/{id}`):

| What | API | Staff page |
|---|---|---|
| Metrics: open findings and time to fix per severity | `GET /api/projects/{id}/metrics?days=90` | `/staff/projects/{id}` |
| Third-party notices (NOTICE) from the latest default-branch SBOM | `GET /api/projects/{id}/notice` | `/staff/projects/{id}/notice` |
| Evidence pack (zip) | `GET /api/projects/{id}/evidence-pack` | `/staff/projects/{id}/evidence-pack` |

## Metrics

- **Open** findings per severity, how many are older than the fix target, and the age of the oldest.
- **Time to fix** for findings fixed in the window: count, median, 90th percentile and maximum days, and how many
  were fixed within the target. Time runs from first seen to the latest "fixed" event. A finding that was reopened
  and fixed again counts from when it was first seen, so the figure errs on the long side.
- Findings closed without a fix (false positive, won't fix, accepted risk), new findings in the window, and open
  findings by kind (SAST, dependency, licence).
- Each problem is counted once: duplicates reported by other engines are left out (ADR 0014).

Fix targets (days) are set under `MrSecScan:Reports:FixTargetDays`. The defaults are critical 7, high 30, medium 90
and low 180. The CRA asks for vulnerabilities to be remedied "without delay" and sets no numbers, so pick targets
your organisation can defend and keep them stable.

## NOTICE

The NOTICE file lists every shipped component in the SBOM, grouped by licence. Development and test dependencies
(`scope: excluded`) are left out, and components without an identified licence come last with a warning. It does
**not** include copyright lines or the contents of upstream `NOTICE` files, which Apache-2.0 requires you to pass
on. Add those by hand before distributing.

## Evidence pack

The evidence pack is a zip with what an auditor, a notified body or a market surveillance authority may ask for
under the CRA (Annex VII technical documentation, Annex I Part II vulnerability handling):

| File | Content |
|---|---|
| `sbom/sbom.cdx.json` | Latest default-branch SBOM (CycloneDX 1.6) |
| `sbom/NOTICE.txt` | Third-party notices |
| `vex/vex.cdx.json`, `vex/vex.csaf.json` | VEX in CycloneDX and CSAF 2.0 |
| `scan/latest.sarif` | Latest default-branch scan |
| `findings/findings.json`, `findings/findings.csv` | All findings and their states, including the commit or changelist that introduced each finding and the one that fixed it |
| `findings/triage-history.csv` | Every state change with who, when and why |
| `metrics/metrics.json` | Metrics over the last 365 days |
| `regulatory/cases.json` | Reporting-clock cases linked to the project, with deadlines and history |
| `disclosure/reports.json` | Disclosure reports linked to the project. Reporter names and email addresses are removed; the credit name is kept |
| `README.md` | What is in the pack, and the commit, time and engines of the latest scan |
| `manifest.json` | SHA-256 and size of every other file |
| `manifest.json.asc` | Detached OpenPGP signature of `manifest.json`, present when `MrSecScan:Csaf` has a signing key |

The signature uses the same key as the CSAF provider ([vex.md](vex.md)). The public key is published at the
URL in `provider-metadata.json`. `manifest.json` lists every file except itself and the signature, because the
signature is made after the manifest is written. Check the listed SHA-256 values, then verify
`manifest.json.asc` against `manifest.json`.

CSV cells that a spreadsheet would run as a formula (starting with `=`, `+`, `-` or `@`) are prefixed with an
apostrophe.

## Not done yet

- Scheduled packs per release, kept with retention.
- Organisation-wide metrics across projects, and trends over time.
- Licence compatibility analysis and copyright extraction (ScanCode Toolkit).
