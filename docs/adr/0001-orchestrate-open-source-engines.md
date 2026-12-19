# ADR 0001: Orchestrate open source engines instead of writing analyzers

**Status:** Accepted, 2026-12-19

## Context
The goal is Coverity-like SAST and Black Duck-like composition analysis for C#, C++, Java (must) and Rust, F# (nice to have). Building analyzers of that depth from scratch would take many person-years. Mature open source engines exist for every required language.

## Decision
mrSecScan wraps existing open source engines through adapters, normalises their output to SARIF and CycloneDX, and focuses its own code on identity/deduplication, policy, workflow, integrations and reporting. Custom rules are written for the shared rule layer (Opengrep) or as engine-native analyzers where needed.

## Consequences
- Fast route to broad coverage; depth is bounded by the engines (notably C++ inter-procedural analysis and snippet matching). Gaps are documented in docs/engines.md.
- Engine upgrades can change results; adapters must be versioned and tested against fixture projects.
- Each engine is a supply-chain dependency and must be pinned and licence-checked.
