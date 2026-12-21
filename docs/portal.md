# Public portal and vulnerability reports

The server includes a small public website where anyone can report a vulnerability in your products, plus a
`security.txt` file (RFC 9116) that tells people where to report. It supports the EU Cyber Resilience Act's duty to
have a coordinated vulnerability disclosure policy and a contact address (Annex I, Part II), the UK PSTI Act's
duty to publish a way to report security issues, and ISO/IEC 29147.

The pages are plain HTML rendered on the server (Blazor static server-side rendering, ADR 0015). They use no
JavaScript, no cookies other than the anti-forgery cookie, and no third-party resources.

## Pages

| Path | What |
|---|---|
| `/` | Short landing page with links |
| `/security/report` | Report form: title, product, versions, description, reporter's view of severity, "exploited" flag, optional name, email and credit |
| `/security/report/status` | Reporter enters the tracking id and secret code to see the status and any message from the team |
| `/security/policy` | Disclosure policy built from the settings below |
| `/.well-known/security.txt` | RFC 9116 file; served only when `PublicUrl` is an https URL. Includes a `CSAF` line pointing at the provider metadata |
| `/.well-known/csaf/` | CSAF provider directory, see [vex.md](vex.md) |

After submitting, the reporter sees a **tracking id** (`VR-` and 8 characters) and a **secret code**. Only a
SHA-256 hash of the code is stored, so it cannot be shown again. Reporters do not need an account.

Protection against abuse:

- Anti-forgery token on every form.
- A hidden honeypot field: a bot that fills it gets a fake receipt and nothing is stored.
- At most `ReportsPerHourPerAddress` reports per client address per hour (answer 429). The limit is kept in
  memory per server instance. Behind a reverse proxy, set `TrustedProxies` or every reporter shares the proxy's
  address.
- Strict headers on all non-API paths: a Content-Security-Policy that allows no scripts and only same-origin
  styles, images and form posts; `X-Frame-Options: DENY`; `Referrer-Policy: no-referrer`; `nosniff`.
- Lengths are limited (title 200, description 20,000 characters).

## Settings (`MrSecScan:Portal`)

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | true | Serve the public pages and security.txt |
| `OrganisationName` | "Our organisation" | Shown on the pages and in the policy |
| `PublicUrl` | empty | Public https base URL, for example `https://security.example.com`. Needed for security.txt |
| `ContactEmail` | empty | Extra `mailto:` contact in security.txt and the policy |
| `EncryptionKeyUrl` | empty | https URL of an OpenPGP key (security.txt `Encryption`) |
| `SecurityTxtExpiresDays` | 180 | security.txt `Expires` is this many days from now (RFC 9116 advises under a year) |
| `PreferredLanguages` | "en" | security.txt `Preferred-Languages` |
| `AcknowledgeWithinDays` | 5 | Promise stated in the policy |
| `DisclosureDeadlineDays` | 90 | Default embargo stated in the policy |
| `ReportsPerHourPerAddress` | 5 | Rate limit per client address |
| `TrustedProxies` | empty | IP addresses of reverse proxies whose `X-Forwarded-For` is trusted |

With environment variables use double underscores, for example `MrSecScan__Portal__PublicUrl`,
`MrSecScan__Portal__TrustedProxies__0`.

If a notification webhook or SMTP is configured, each new report sends a `vulnerability_report.received` event
(reports marked as actively exploited say so in the text, because they may start the CRA reporting clock).
The daily digest does not hold these alerts.

## Exposing the portal safely

The `/api` paths use API keys only. Publish **only** the public paths to the internet and keep `/api` (and, if you
prefer, `/staff`) on the internal network. For example with nginx:

```nginx
location = /.well-known/security.txt { proxy_pass http://mrsecscan:8080; }
location ^~ /.well-known/csaf/ { proxy_pass http://mrsecscan:8080; }
location ~ ^/(security(/.*)?|portal\.css)?$ { proxy_pass http://mrsecscan:8080; }
location / { return 404; }
```

and set `MrSecScan__Portal__TrustedProxies__0` to the proxy's address.

## Handling reports (security team)

API key required.

| Method and path | Purpose |
|---|---|
| `GET /api/reports?status=` | Reports, actively exploited first, then newest. `status=open` means received, triaging or accepted |
| `GET /api/reports/{id}` | One report with its full history |
| `POST /api/reports/{id}` | `{status, noteToReporter, internalNote, projectId}`; any field may be null to keep it. Every change is recorded with the API key's name |

Statuses: `received`, `triaging`, `accepted`, `rejected`, `duplicate`, `fixed`, `published`. The reporter sees
the status label and `noteToReporter`; `internalNote` is never shown to them.

## Not done yet

- Email to reporters on status change (reporters check the status page for now).
- Attachments (deliberately left out: they need malware scanning and storage outside PostgreSQL).
- CRA Article 14 reporting clock for actively exploited vulnerabilities (next part of step 4).
- A CAPTCHA-free proof-of-work if the honeypot and rate limit are not enough.
