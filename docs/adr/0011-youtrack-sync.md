# ADR 0011: YouTrack two-way sync by polling the REST API

**Status:** Accepted, 2026-12-19 (agent decision within the agreed plan; owner may revisit)

## Context
Step 3 needs findings to reach developers where they work (YouTrack), and their decisions to come back into mrSecScan's audit trail. YouTrack offers a REST API (issues, commands) and workflow scripts (JavaScript, running inside YouTrack). Webhook-style notifications need a workflow installed in each YouTrack project.

## Decision
- The server syncs with YouTrack over the REST API using a permanent token. No YouTrack library is used: it is plain HTTP and JSON, so there is no proprietary dependency.
- The sync polls, by default every 15 minutes, and can also be triggered through the API. Polling works with YouTrack Cloud and Server alike, needs no YouTrack-side installation, and works from on-premise networks that YouTrack cannot call back into.
- Updates use the YouTrack command language (`State Fixed`, `State Reopened`, plus optional create and priority commands), so custom field types do not need to be known, and teams can adapt the commands to their workflow.
- mrSecScan stays the source of truth for whether a finding is fixed: only scans set fixed or reopened. YouTrack states change triage only through a configurable map, only when they change, and every change is recorded with actor `youtrack`.
- Each issue carries the finding's fingerprint, and the sync searches for it before creating an issue, so an interrupted sync cannot create duplicates.

## Consequences
- YouTrack changes arrive with a delay of up to the sync interval. A YouTrack workflow that calls a server webhook can come later.
- One YouTrack instance per server, and one token (one acting user).
- The sync is not tested against a live YouTrack in CI. An in-memory fake covers the API calls the sync makes.
