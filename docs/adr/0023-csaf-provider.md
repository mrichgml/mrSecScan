# ADR 0023: CSAF provider directory with OpenPGP signatures

**Status:** Accepted, 2026-12-20 (agent decision within the agreed plan; owner may revisit)

## Context

ADR 0013 exports CSAF VEX on demand. Each export is a new document at version 1. CSAF 2.0 asks a provider to publish `provider-metadata.json`, a directory or ROLIE index, and to advertise that metadata from `security.txt`. A trusted provider also publishes hashes, OpenPGP signatures and the public key. The evidence pack had a SHA-256 manifest and no signature.

## Decision

- Publish a directory distribution under `/.well-known/csaf/` when the portal is enabled and `PublicUrl` is https. One VEX document per project that has a default-branch scan. The tracking id stays `mrsecscan-vex-<project id>`.
- The integer version counts default-branch scans and dependency triage events. `revision_history` lists every version. Document bytes stay stable until that state changes.
- Sign documents with BouncyCastle.Cryptography (MIT) when `MrSecScan:Csaf` has a private key. The role is then `csaf_trusted_provider`. Without a key the role is `csaf_provider` and documents are unsigned.
- `security.txt` includes the `CSAF` field. The same key signs the evidence pack `manifest.json`.
- CI validates the published document with the existing CSAF validator.

## Consequences

- The on-demand `/api/projects/{id}/vex?format=csaf` export stays a fresh version-1 document.
- The private key comes from configuration or a mounted file. It is not stored in the database.
- ROLIE feeds are not published. Directory distribution meets the provider role.
