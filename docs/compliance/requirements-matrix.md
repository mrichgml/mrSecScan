# Compliance requirements matrix

Maps legal and standards requirements to mrSecScan features, so we build what compliance actually needs and can show evidence for it.

> **Not legal advice.** This is an engineering aid. Requirements were checked against public sources in December 2026; laws and guidance change. Confirm obligations for your own products with a qualified adviser. Each row should be re-verified when the feature is built.

Legend for **Phase**: 1–4 = roadmap step that delivers it. **Evidence** = what mrSecScan can produce for an auditor.

## Legislation in scope

| Instrument | Jurisdiction | Status (Dec 2026) | Relevance |
|---|---|---|---|
| Cyber Resilience Act (Regulation (EU) 2024/2847) | EU | In force since 10 Dec 2024. Vulnerability and incident **reporting applies from 11 Sep 2026**. Full obligations apply from 11 Dec 2027 | Core driver: products with digital elements placed on the EU market |
| NIS2 Directive (EU) 2022/2555 | EU | Applies via national laws (transposition deadline Oct 2024; some states late) | Essential/important entities: supply chain security, secure development, vulnerability handling |
| Product Security and Telecommunications Infrastructure (PSTI) Act 2022 + 2023 Regulations | UK | In force since 29 Apr 2024 | Consumer connectable products: vulnerability disclosure policy, security update period, no default passwords |
| Cyber Security and Resilience Bill | UK | Before Parliament (Lords stages during 2026); not yet law | Extends NIS to managed service providers, data centres and critical suppliers; tighter incident reporting |
| Software Security Code of Practice (DSIT/NCSC, 2025) | UK | Voluntary | Secure design, build environment, deployment and maintenance, communication with customers |
| EO 14028, NIST SSDF (SP 800-218), CISA SBOM minimum elements | US | Guidance / federal procurement | SBOMs, secure development attestation |
| DORA (EU) 2022/2554 | EU (finance) | Applies since 17 Jan 2025 | ICT risk and third-party risk for financial entities |

Supporting standards: ETSI EN 303 645 (consumer IoT), IEC 62443-4-1 (secure product development lifecycle), ISO/IEC 27001:2022 A.8.25–A.8.28 (secure development, secure coding), BSI TR-03183-2 (SBOM technical guideline), CEN/CENELEC harmonised standards for the CRA (in preparation).

## EU Cyber Resilience Act

| Ref | Requirement (summary) | mrSecScan feature | Phase | Evidence |
|---|---|---|---|---|
| Annex I Part I(2)(a) | No known exploitable vulnerabilities at release | Release gate in TeamCity: block on unresolved critical/high and any KEV-listed vulns | 2 | Gate result per build, release report |
| Annex I Part I | Secure by design, minimise attack surface | SAST rules mapped to CWE Top 25 / OWASP | 2 | SAST trend report |
| Annex I Part II(1) | Identify and document components, including an SBOM in a commonly used machine-readable format covering at least top-level dependencies | CycloneDX/SPDX SBOM per build, stored and versioned | 2 | SBOM archive per release |
| Annex I Part II(2) | Address and remediate vulnerabilities without delay, including via security updates | Triage workflow, YouTrack sync, VEX export (CycloneDX/CSAF) of exploitability decisions, SLA tracking by severity | 3 | VEX documents, time-to-fix report |
| Annex I Part II(3) | Regular effective tests and reviews of security | Scheduled scans, scan on every build | 2 | Scan history |
| Annex I Part II(4) | Publicly disclose fixed vulnerabilities (description, impact, severity, remediation) | CSAF advisory generation and publishing | 4 | Published advisories |
| Annex I Part II(5) | Coordinated vulnerability disclosure policy | Portal disclosure policy page + intake form | 4 | Policy page, intake log |
| Annex I Part II(6) | Contact address for reporting vulnerabilities | Portal intake form, `security.txt` generator | 4 | Intake records |
| Annex I Part II(7) | Secure distribution of updates | Out of scope (release tooling); mrSecScan signs its own releases | — | — |
| Annex I Part II(8) | Security updates disseminated without delay, free of charge | Advisory + affected-version tracking | 4 | Advisory history |
| Art. 13(6) | Report vulnerabilities in integrated components to the component maintainer | "Report upstream" action on dependency findings | 3 | Upstream report log |
| Art. 14(1)–(2) | Notify actively exploited vulnerabilities to CSIRT/ENISA: early warning within 24 h, notification within 72 h, final report within 14 days of a fix being available | KEV and intake flag "actively exploited"; reporting clock with deadlines and draft notification content (done: `docs/reporting-clock.md`) | 4 | Timestamped clock and submitted drafts |
| Art. 14(3)–(4) | Severe incidents: 24 h / 72 h / 1 month | Same clock, incident type | 4 | As above |
| Art. 14(8) | Inform users of actively exploited vulnerabilities and mitigations | User notification template from advisory (done: `users_informed` draft) | 4 | Notification records |
| Art. 31 + Annex VII | Technical documentation including vulnerability handling process and SBOM | Compliance evidence pack export (done: `docs/compliance-reports.md`) | 4 | Evidence pack (machine-readable zip with checksums; PDF summary not yet) |
| Art. 24 | Open source stewards: lighter regime (security policy, cooperation) | mrSecScan's own SECURITY.md and process | 1 | SECURITY.md |

## EU NIS2

| Ref | Requirement (summary) | mrSecScan feature | Phase | Evidence |
|---|---|---|---|---|
| Art. 21(2)(d) | Supply chain security | SBOM + vulnerability + licence analysis of third-party code | 2 | Component risk report |
| Art. 21(2)(e) | Security in acquisition, development and maintenance, including vulnerability handling and disclosure | SAST, triage workflow, disclosure portal | 2–4 | Process + scan records |
| Art. 21(2)(f) | Assess effectiveness of risk-management measures | Dashboards: open risk, time to fix, coverage | 4 | Metrics report |
| Art. 23 | Incident reporting 24 h / 72 h / 1 month | Reporting clock (shared with CRA) | 4 | Clock records |

## UK

| Ref | Requirement (summary) | mrSecScan feature | Phase | Evidence |
|---|---|---|---|---|
| PSTI Regs Sch.1 para 2 | Publish how to report security issues, with acknowledgement and status updates | Portal intake with tracking ID and status page | 4 | Intake log |
| PSTI Regs Sch.1 para 3 | Publish the minimum security update period | Product metadata field "support period", shown in reports and portal | 4 | Product record |
| PSTI Regs Sch.1 para 1 | No universal default passwords | Opengrep rules for hard-coded credentials/defaults | 2 | SAST findings |
| CS&R Bill (when enacted) | Supply chain duties, incident reporting for in-scope providers | Reuse NIS2 features; revisit when final text and secondary legislation are published | — | — |
| Software Security CoP principles 1–4 | Secure design, build environment, deployment/maintenance, customer communication | SAST, SBOM, signed builds, advisories | 2–4 | Combined evidence pack |

## US and international guidance

| Ref | Requirement (summary) | mrSecScan feature | Phase | Evidence |
|---|---|---|---|---|
| CISA/NTIA SBOM minimum elements | Supplier, component name, version, unique ID, dependency relationship, author, timestamp | SBOM validator checks minimum elements before export | 2 | Validation report |
| NIST SSDF PW.7, PW.8 | Review/analyse code; test executable code | SAST in CI | 2 | Scan history |
| NIST SSDF RV.1–RV.3 | Identify, assess, remediate vulnerabilities; root cause | Triage, VEX, CWE trends | 3–4 | Reports |
| NIST SSDF PS.3 | Archive and protect each release, including provenance/SBOM | SBOM archive per release | 2 | SBOM archive |
| BSI TR-03183-2 | SBOM format and content requirements (CycloneDX 1.5+ or SPDX 2.2.1+) | SBOM validator profile "BSI" | 2 | Validation report |
| IEC 62443-4-1 SVV/DM practices | Security verification, defect management | SAST + triage audit log | 2–3 | Audit log |
| ISO/IEC 27001 A.8.28 | Secure coding | SAST, coding rules | 2 | SAST reports |

## Licence compliance (all jurisdictions)

Not cyber security law, but required for distribution: identify licences of all components, honour obligations (attribution, source offer for copyleft), and avoid incompatible combinations. Features: licence policy engine (phase 2), NOTICE/attribution file generation (phase 4), licence report per release (phase 4).

## Sources

- European Commission, CRA reporting: https://digital-strategy.ec.europa.eu/en/policies/cra-reporting
- Ireland NCSC CRA overview: https://ncsc.gov.ie/cra/
- UK Parliament, Cyber Security and Resilience Bill: https://bills.parliament.uk/bills/4035
- GOV.UK, Bill summary: https://www.gov.uk/government/publications/deleted-cyber-security-and-resilience-network-and-information-systems-bill-factsheets/summary-of-the-bill
