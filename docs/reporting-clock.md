# Reporting clock (CRA Article 14, NIS2 Article 23)

Since 11 September 2026, manufacturers of products with digital elements sold in the EU must report **actively
exploited vulnerabilities** and **severe incidents** affecting their products through ENISA's Single Reporting
Platform (SRP), on fixed deadlines. NIS2 essential and important entities have the same 24 h / 72 h / one month
pattern for significant incidents. mrSecScan keeps the clock, sends alerts before each deadline, drafts the text
for each report and records what was submitted and when. A person submits the reports on the SRP or the national
authority's portal (the SRP has no API yet), then records the submission in mrSecScan.

## Deadlines

| Stage | Actively exploited vulnerability (CRA) | Severe incident (CRA) or significant incident (NIS2) |
|---|---|---|
| Early warning | 24 hours after becoming aware | 24 hours after becoming aware |
| Notification | 72 hours after becoming aware | 72 hours after becoming aware |
| Final report | 14 days after a corrective or mitigating measure is available | One month after the notification was submitted |
| Inform users | Without undue delay (CRA Art. 14(8)); recorded, not timed | — |

The clock runs from the **became-aware** time you enter, not from when the case was opened in mrSecScan. ENISA
notes that the SRP's own 72-hour counter currently starts 48 hours after the early warning, so it can disagree
with the legal deadline; mrSecScan always counts from awareness.

Sources: [Commission CRA reporting page](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting),
[ENISA SRP FAQ](https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/frequently-asked-questions)
(both checked 2026-12-20).

## Working a case

All endpoints need an API key.

1. **Open a case** as soon as you know: `POST /api/regulatory-cases` with `kind`
   (`actively_exploited_vulnerability` or `severe_incident`), `regime` (`cra`, the default, or `nis2`, incidents
   only), `title`, `productName` and `awareAt`. To start from a public portal report, pass
   `vulnerabilityReportId`; title, product, versions and description are copied from it. A
   `regulatory_case.opened` webhook goes out with the first two deadlines.
2. **Fill in what you know** with `PATCH /api/regulatory-cases/{id}`: `details`, `severityAndImpact`,
   `natureOfExploit`, `maliciousActor`, `rootCause`, `mitigations`, `memberStates`, `cveId`, `euvdId`. Every change
   is in the case history; changing `awareAt` is recorded with the old and new time.
3. **Get the draft** for the next stage: `GET /api/regulatory-cases/{id}/draft?stage=early_warning` (or
   `notification`, `final_report`, `users_informed` for a notice to users). Missing information is marked
   `[to be completed]`. Copy it into the SRP form.
4. **Record the submission**: `POST /api/regulatory-cases/{id}/submissions` with `stage`, optional `at` (defaults
   to now) and the SRP `reference`. Late submissions are marked with how late they were.
5. When a fix ships, `PATCH` `correctiveMeasure` and `correctiveMeasureAvailableAt`; the vulnerability final report
   clock starts.
6. **Close** with `POST /api/regulatory-cases/{id}/close` and a reason (for example "All reports submitted" or
   "Not actively exploited after investigation").

`GET /api/regulatory-cases` lists open cases, most urgent deadline first (`?open=false` includes closed ones).
`GET /api/regulatory-cases/{id}` shows each stage with its due time and state: `pending`, `due_soon`, `overdue`,
`submitted`, `submitted_late` or `not_started`.

## Alerts

A background job checks every few minutes and sends to the configured notification channels (webhook and SMTP). These alerts are immediate even when the daily finding digest is on:

- `regulatory_deadline.due_soon` once per stage, `WarnHoursBefore` hours before the deadline;
- `regulatory_deadline.overdue` once per stage when the deadline has passed without a recorded submission.

Changing a case resets its alerts, so a moved deadline alerts again. `POST /api/regulatory-cases/check` runs the
check at once.

| Setting | Default | Meaning |
|---|---|---|
| `MrSecScan:ReportingClock:CheckIntervalMinutes` | 5 | How often deadlines are checked; 0 turns the job off |
| `MrSecScan:ReportingClock:WarnHoursBefore` | 6 | Hours of warning before each deadline |

## Not done yet

- Opening and editing cases from the staff pages (they show cases, drafts, submissions and closing; opening and editing is API-only for now).
- Suggest a case automatically when a dependency finding is in the CISA KEV list or a portal report is marked as
  exploited and accepted.
- Submit through the SRP API once ENISA offers one; intermediate reports on request (Art. 14(4)).
- UK reporting duties if the Cyber Security and Resilience Bill becomes law with different deadlines.
