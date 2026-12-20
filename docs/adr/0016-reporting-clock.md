# ADR 0016: Reporting clock for CRA Article 14 and NIS2 Article 23

Status: Accepted 2026-12-20

## Context

CRA Article 14 reporting has applied since 11 September 2026: actively exploited vulnerabilities and severe
incidents need an early warning in 24 hours, a notification in 72 hours and a final report (14 days after a fix for
vulnerabilities, one month after the notification for incidents), all through ENISA's Single Reporting Platform.
NIS2 Article 23 has the same pattern for significant incidents. Missing a deadline is a compliance failure, and the
evidence that reports were made on time is what an auditor asks for.

## Decision

- A `RegulatoryCase` per reportable event, with the became-aware time, the facts the reports need, submission
  times per stage and an append-only event history. Deadlines are computed, not stored, so a corrected became-aware
  time or a new fix date moves them consistently.
- mrSecScan drafts and records; people submit. The SRP has no API at launch, and a regulator submission should be
  a deliberate human act.
- A background job sends one "due soon" and one "overdue" webhook alert per stage; sent alerts are stored on the
  case and reset when the case changes.
- One clock for CRA and NIS2; NIS2 is limited to incidents.
- No automatic case creation yet: deciding that something is "actively exploited" is a judgement. Suggestions from
  KEV and portal reports can come later.

## Consequences

- Deadline rules live in one small class (`ReportingClock`) with unit tests; if the law or guidance changes, only
  it changes.
- Calendar-month arithmetic follows .NET `AddMonths` (31 January plus one month is 28 or 29 February).
