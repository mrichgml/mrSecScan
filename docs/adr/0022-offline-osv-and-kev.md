# ADR 0022: Offline OSV databases and scheduled KEV refresh

**Status:** Accepted, 2026-12-20 (agent decision within the agreed plan; owner may revisit)

## Context
ADR 0006 left offline database bundles as future work. Air-gapped installs cannot call OSV.dev or deps.dev. OSV-Scanner 2.8.0 can match against a local database when `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` points at a folder of `osv-scalibr/<ecosystem>/all.zip` files. CISA publishes the Known Exploited Vulnerabilities catalogue as JSON under CC0.

## Decision
- `mrsecscan download-db` downloads chosen ecosystem zips from `https://osv-vulnerabilities.storage.googleapis.com` and the CISA KEV feed into one folder.
- `scan --offline-db <folder>` uses only that folder: OSV-Scanner `--offline --no-resolve`, no licence lookup, and `kev.json` from the folder unless `--kev` is set.
- The server refreshes KEV on a schedule (default 24 hours), stores the CVE ids, and flags matching dependency findings. Air-gapped servers set `MrSecScan:Kev:SourceFile` to a copied catalogue, or set the interval to 0.
- mrSecScan does not vendor or redistribute the OSV databases. Each record keeps its upstream licence.

## Consequences
- Offline scans do not resolve Maven transitive dependencies and do not fill licence data from deps.dev.
- A downloaded folder must be refreshed and recopied; the air-gapped scanner does not update it.
- EPSS download stays backlog work.
