# ADR 0018: Clippy for Rust SAST, Opengrep rules for injection and TLS gaps

**Status:** Accepted, 2026-12-20 (agent decision within the agreed plan; owner may revisit)

## Context
Rust is a "nice to have" language in the owner requirements. docs/engines.md listed Clippy (MIT OR Apache-2.0) and cargo-geiger. Clippy ships with the Rust toolchain, runs as `cargo clippy`, and can emit compiler JSON. cargo-geiger only counts `unsafe` usage; it does not report CWE-mapped findings. Clippy's default set is mostly style and correctness. Several restriction lints (`unwrap_used`, `indexing_slicing`, `mem_forget`) are security-relevant but allow-by-default, and Clippy does not cover command injection, SQL built with `format!`, hard-coded secrets, or disabled TLS verification.

## Decision
- Add a Clippy adapter (`src/MrSecScan.Engines.Rust`) that discovers Cargo workspaces and packages, runs `cargo clippy --all-targets --message-format=json`, enables a fixed list of security-relevant lints, and maps only those lints to SARIF with CWEs.
- Pin Rust 1.100.1 / Clippy 0.1.100 in CI and in the scanner image.
- Add Opengrep rules under `rules/opengrep/rust/` for hard-coded credentials, shell `-c` commands, SQL `format!`, and `danger_accept_invalid_certs` / `danger_accept_invalid_hostnames`.
- Do not adopt cargo-geiger now.
- Rely on the existing OSV-Scanner adapter for crate advisories. Verified 2026-12-20: OSV-Scanner 2.8.0 reads `fixtures/rust/Cargo.lock`, lists crates.io packages, and reports RUSTSEC-2020-0071 / GHSA-wcg3-cvx6-7396 for `time` 0.1.44.

## Consequences
- Scanning a Rust crate runs `cargo clippy`, which compiles the crate and any build scripts. Untrusted repositories need a disposable environment, as with the Roslyn and SpotBugs builds.
- Style lints from `clippy::all` are dropped so SARIF stays security-focused. Restriction lints can still false-positive on intentional `unwrap` in tests; triage handles that.
- Clippy needs a C linker when a dependency has a build script; the scanner image installs `gcc`.
