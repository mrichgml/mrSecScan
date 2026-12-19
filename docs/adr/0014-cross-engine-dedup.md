# ADR 0014: Group findings that several engines report for the same problem

Status: Accepted 2026-12-19

## Context

mrSecScan runs several engines per language on purpose (ADR 0001, 0005, 0010), so one bug is often reported two or
three times. On the fixtures, 9 problems were each reported by two engines (for example clang-tidy and Cppcheck on
the same null dereference, SpotBugs and PMD on the same hard-coded key). Showing, triaging and raising YouTrack
issues for each copy wastes reviewers' time.

## Decision

- Group on the server, after each upload, not in the CLI: the CLI output stays a faithful record of each engine,
  and grouping needs the project's history (which finding came first, which was triaged).
- Rule: SAST findings from **different engines** at the **same path and line** that share **at least one CWE**.
  Groups are transitive. Fixed findings, findings without a CWE, dependency and licence findings are not grouped.
- The primary is the most severe, then the oldest, then by engine and rule name. The others get `DuplicateOfId`.
  Groups are recomputed on every upload, so they follow the code as findings come and go.
- Each finding keeps its own fingerprint and lifecycle; an engine that stops reporting still fixes its own finding.
- The findings list, open counts and YouTrack issue creation use primaries only (`includeDuplicates=true` shows
  all). Triage on a primary is copied to its open duplicates, with audit entries. A duplicate that appears after
  the primary was triaged takes that decision. Expiry notifications are sent for primaries only.
- The Rider plugin hides server-side duplicates in local scans by matching fingerprints.

## Consequences

- Exact line match misses engines that report the same problem a line apart, and problems the engines map to
  different CWEs (for example CWE-416 vs CWE-672 on one line in the C++ fixture). A line tolerance or a CWE
  equivalence table can be added later if real projects show the need.
- The CLI's SARIF, TeamCity inspections and the `--fail-on` gate still count each engine's report.
- Existing data is grouped at the next upload after the migration (`Dedup`).
