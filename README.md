# SAURON ASM

<p align="center">
  <img src="https://repository-images.githubusercontent.com/1379076895/c73de05c-e09a-44c6-af00-c0d63f7acafc" alt="Sauron ASM — open source attack surface management. Know your surface before they do." width="100%">
</p>

**External Attack Surface Management platform** — discover, monitor and assess everything your organization exposes to the internet, from a single dashboard.

Sauron maps your company's external footprint (domains, subdomains, IPs, open ports, endpoints, technologies, mobile apps, exposed files, admin panels), scans it for vulnerabilities and misconfigurations, tracks how the surface changes over time, and uses an AI layer to cut through the noise.

> 🇪🇸 [Versión en español](README.es.md)

---

## Highlights

- **Company-centric inventory** — everything hangs off a company: root domains, subdomains, IPs, neighbor hosts (reverse-IP co-hosted domains), endpoints, technologies, mobile apps. First-seen / last-seen tracking with real deltas between scans.
- **Multi-source discovery** — crt.sh (incl. O= organization match), Certificate Spotter, Wayback Machine, permutations, grep.app, GitHub, reverse IP, and optional SecurityTrails / OTX / Hunter / HIBP keys.
- **AI-assisted discovery** — an LLM brainstorms likely domains for a company and verifies them (DNS/HTTP) before they enter the inventory; mobile apps found in the App Store / Google Play are classified by the LLM as official / suspicious / unrelated.
- **Review workflow** — suspicious assets (e.g. third-party apps with colliding brand names) can be approved (become officially monitored) or rejected, individually or in bulk.
- **Real scanning tools** — nuclei, subfinder, httpx, katana, naabu and trufflehog ship inside the backend image, alongside ~34 built-in modules: TLS, headers, cookies, email security (SPF/DMARC), exposed files, admin panels, JS secret mining, cloud buckets, API/docs exposure (incl. Postman & GitHub), credential combo leaks, smart fuzzing with curated wordlists + LLM-directed paths (it backs off on WAF walls and stops when a host stops answering), and more. A headless-browser **detector** (Chromium + Wappalyzer) reads the technologies a page only shows once its JavaScript runs.
- **Versions where the page hides them** — when the fingerprint finds a product but not its version, it is taken from the library versions detected in the JS files (Next.js…), and WordPress's from its RSS feed or its OPML export. Then nuclei runs only its own detection templates for the technologies still missing a version (a product's version endpoint or login page, a WordPress plugin's readme.txt): read-only GET/HEAD templates, no out-of-band server (`-ni`), a few requests per host.
- **Service versions from the open ports** — the ports naabu finds are read for what each service says about itself: OpenSSH and Dropbear, vsftpd / ProFTPD / FileZilla, Exim / Postfix / Sendmail, Dovecot, MySQL / MariaDB handshakes and the Server header of the alternate web ports. They join the technology inventory, and the CVE cross, with the version the banner states; nothing is guessed from a port number.
- **Dependency versions from exposed manifests** — a `composer.lock`, `composer.json`, `package-lock.json`, `package.json` or `yarn.lock` the site serves is reported as an exposure and also read: each dependency with an exact version becomes a technology (`laravel/framework (composer)`, `lodash (npm)`) crossed with the advisories of its registry. Version ranges are not versions and are left out.
- **Fingerprints you can explain** — every technology keeps who detected it (a header, a cookie, the page HTML, the generator tag, httpx or the browser detector, a nuclei template, a port banner, a manifest), shown with it in the scan sheet. A host that answers with a WAF or bot-manager challenge page (Cloudflare, Radware, DataDome, PerimeterX, Imperva, Akamai, AWS WAF…) is not fingerprinted: that page is the vendor's, not the site's, and reading it would invent technologies.
- **Discovery vs. vulnerability scanning are separate pipelines** — each has its own enable switch and recurrence (daily / weekly / monthly) per domain, per company and globally. Vulnerability scans can skip discovery and only assess inventoried assets.
- **Agent Scan** — an autonomous AI agent that reasons over the deterministic results, picks next steps and narrates what it's doing in real time.
- **Security rating** — Xpanse-style letter grade per domain and per company, with saturation-aware scoring, historical trend charts, and coherent badge/grade caps.
- **Remediation workflow** — persistent findings with fingerprinting (open / accepted / fixed / false positive), auto-fixed detection on subsequent full scans, and compliance mapping to NIST CSF, ISO 27001, PCI DSS and CIS Controls.
- **Automatic coverage scan** — optional (off by default), runs only inside a time window (default 22:00–06:00 in the configured timezone) and tops up idle workers: it probes unprobed hosts, scans the alive ones never scanned and then the stalest, takes turns between companies, rechecks down hosts weekly and never scans them. Daily cap, batch size and staleness are settings; the dashboard shows the coverage bars with a link to each gap.
- **Hosts that go down are put on hold, not resolved** — when a host is confirmed down (two failed checks in a row, or down for 24 h), its open and accepted findings move to **offline**: they keep their previous status and the date the host went down, leave the score and the counts, and show greyed in the CVE view, remediation, the CSVs and the PDFs. They come back on their own when the host answers again. After 30 days down, or when its name no longer resolves, the host is suggested for **retirement**: retiring it closes its findings, and they reopen if it is ever seen again. An offline finding can still be ruled out as a false positive.
- **Analytics** — the coverage bars have three parts that never overlap: scanned while online, offline (confirmed down) and still pending, with the total. A timeline shows how many findings are alive each day per category (vulnerability, misconfiguration, data/asset exposure, info), with a checkbox to show or hide each one.
- **Scans per company** — Analytics lists how many scans each company has had: in all and in the last 30 days, by kind (full, per host, per module, discovery, agent), how many failed or were interrupted, which are running and when the last one started.
- **Built for large inventories** — the dashboard loads every company (no cap) and pages the company and host tables; host search treats an exact name as that host only, `*.acme.com` as its subdomains and anything else as a substring (the same rules in remediation). Answers are gzip-compressed, the dashboard polls only the scans in flight and reloads only the companies being scanned, and a scan that just ended shows as completed in the history right away.
- **Global remediation** — one view across every company (`/remediations`) next to the per-company one. Its filters chain like a funnel: pick a company and the status, type and AI-verdict boxes count only that company's findings, and so on in every direction; each filter has select-all / clear-all.
- **AI triage that only suggests** — the LLM judges findings the rules cannot: leaked-path hits, brand mentions on GitHub/Postman, browser-library CVEs, feed CVEs whose version could not be compared (from the CVE's own description and conditions) and admin pages (from a title / password-field / form summary). It answers confirmed, public by design or noise, never changes a status or the score, and defaults to "confirmed" when unsure. Full-stack frameworks (Next.js…) keep their server-side CVEs. Changing a prompt re-asks the verdicts given under the old one.
- **Fewer false positives in admin panels** — hosts that answer 401 alike are one host-wide rule, not many panels; a big page with only loose words ("login", "dashboard") is an app shell unless it shows a password field or a known product; a Spring actuator is critical only when its index lists sensitive endpoints.
- **Secrets by what they are worth** — a pattern match proves a string has the shape of a key, not that it opens anything. Shapes that ship in the browser by design (Google API keys, Stripe publishable keys, generic key-near-a-keyword candidates) are capped at medium or low until something verifies them; shapes that are only ever private (private keys, GitHub / live Stripe / Slack tokens, credentials in a URL) keep their severity. A key the gateway accepts is critical on its own. Each line carries its own severity, so one real key no longer makes the endpoint list read as critical.
- **WAF/CDN discovery beyond headers** — besides headers, cookies and a block page (more vendors: Azure, Google Cloud Armor, Akamai, Citrix, Barracuda, FortiWeb, DataDome, Radware) and, when no mark shows, how the host answers inert attack-looking requests (SQLi, XSS, traversal, a scanner user-agent: refused while an ordinary request passes means a WAF), the verdict folds in the technology fingerprint, the CNAME targets and IPs (vendor-published Cloudflare / CloudFront / Fastly ranges, refreshed daily) and the front door that sibling hosts of the same company share (an inference, confidence 50, never passed on). A host that never answers gets no verdict. WAF and CDN are two separate verdicts: a CDN does not stand in for a WAF (with neither the finding is medium, behind a CDN only it is low, with a WAF there is none). A mark that only says where the site is hosted (Google's front end, an AWS API Gateway, an Azure Application Gateway) is shown as hosting, not as protection: Cloud Armor and the Application Gateway WAF are named only when the host is seen refusing attacks, and block-page text counts only on a block or challenge page. Detection is passive: "no fingerprint" is not "no WAF", and a manual mark always wins.
- **Reports menu** — in the host list header: CSV of the list you are looking at, CSV of every other asset kind and the company PDF.
- **Vulnerability alerts** — public feeds (CISA KEV, NVD, CVE.org, FIRST EPSS) are matched against the technologies detected on your hosts: each alert lists the affected hosts (with their WAF) and can be exported to CSV (with the remediation status, the host status, the status before going offline and the offline date). One click re-scans the hosts of every alert, of one alert or of a single host: a light scan that re-reads whether the host is up, the technology version and the WAF, with a live progress bar, and the cross is computed again when each one ends. Exposure can be confirmed with **nuclei** using read-only templates — official ones or AI-written — that a person reviews and approves; an optional automatic mode writes, approves and runs them after each feed refresh.
- **Breaches & leaks** — a per-domain breach report from several sources, each with its own switch in Settings (HIBP, Hunter, LeakCheck, ProxyNova, crt.sh, grep.app), plus IntelX: the domain's emails, which of them appear in leaks or pastes, and the hosts those leaks name (they join the inventory). Credentials are revealed only on demand, matched on the exact email, and never stored. A LeakCheck key adds an on-demand per-email lookup.
- **MITRE ATT&CK and attack chains** — open findings are mapped to ATT&CK techniques (v20.1) and combined into attack-path hypotheses (leaked credentials + reachable login, exploitable public app — including monitored vulnerability alerts, marked unverified until nuclei confirms them —, exposed secrets, spoofable email…), per company or per host, each with the cheapest step to fix to break it. An optional **AI viability review** (one click, suggestion only) rates each chain plausible / weak / unlikely, says what is missing to be sure and proposes a read-only next step; it never changes the score. Exports an ATT&CK Navigator layer and a PDF section; nothing is probed or exploited to build them.
- **Exports and reports** — CSV/JSON exports, global or per company: the asset inventory, a **host × IP** inventory (one row per host and IP pair: company, domain, subdomain, host, IP, ports, technologies, WAF, findings, CVEs) and every **path** found on each host. PDF reports per company and per asset.
- **SauronBot** — a cheerful in-app AI assistant (floating chat or full page) that answers questions about companies, assets, scans, dates and findings, with guardrails against prompt injection and secret redaction.
- **Dashboards that match** — the global dashboard and the per-company dashboard are the same component; one is just pre-filtered. Both support date-range comparison (deltas between any two scans).
- **Ad-hoc scans by host or IP** — a one-off scan accepts a hostname or an IP; an IP not yet in the inventory is added to the company you pick first. Nothing is scanned when assets are added or imported.
- **RBAC + edge gate** — users with viewer / operator / admin roles (any user can change their own password; doing so signs out their other sessions), plus an optional HTTP-Basic network gate with IP whitelist in front of the app login.
- **Notifications** — webhook (Slack/Discord/generic) on new assets, critical findings and grade changes.
- **Proxy pool** — optional outbound IP rotation via proxy file or rotating gateway.
- **i18n** — full English / Spanish UI, switchable at runtime.

## Stack

| Layer    | Tech                                                                 |
|----------|----------------------------------------------------------------------|
| Backend  | FastAPI · Tortoise ORM · PostgreSQL 16 · httpx · asyncio scan queue   |
| Frontend | React 18 · TypeScript · Vite · Tailwind CSS · react-router · recharts |
| Tools    | nuclei · subfinder · httpx · katana · naabu · trufflehog (in-image)  |
| Detector | Node · headless Chromium · Wappalyzer (technologies rendered by JS)   |
| AI       | Any OpenAI-compatible endpoint (Azure AI Foundry, Azure OpenAI, …)   |
| Deploy   | Docker Compose (db + backend + detector + nginx frontend)             |

## Quick start

```bash
# 1. Configure (one env file, at the repo root — used by compose and the backend)
cp .env.example .env
#    REQUIRED: set POSTGRES_PASSWORD,
#    keep AUTH_ENABLED=true — then AI_API_KEY / AI_BASE_URL / AI_MODEL, edge gate, …

# 2. Bring the stack up
docker compose up -d --build

# 3. Open the app
open http://localhost:5173
```

With `AUTH_ENABLED=true` and zero users, the first visit offers **bootstrap**: create the first admin and you're in. Roles can then be managed from **Users**.

> **Upgrading from ≤1.1?** the old `backend/.env` is no longer read: move it to the repo root as `.env` (`mv backend/.env .env`).

### Key environment variables (`.env`)

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | Postgres DSN (inside compose it's set to the `db` service) |
| `AI_API_KEY` / `AI_BASE_URL` / `AI_MODEL` | LLM endpoint (Azure AI Foundry / Azure OpenAI / any OpenAI-compatible API) |
| `AUTH_ENABLED` | `true` enforces Bearer-token auth with RBAC (**required** for any exposed deployment; `false` is dev-only) |
| `SCAN_WORKERS` | Parallel scan workers in the asyncio queue |
| `EDGE_AUTH_ENABLED` / `EDGE_AUTH_USER` / `EDGE_AUTH_PASSWORD` / `EDGE_ALLOWED_IPS` | HTTP-Basic gate + IP whitelist (local/LAN always passes) |
| `PROXY_ENABLED` / `PROXY_FILE` / `PROXY_GATEWAY` | Outbound IP rotation |
| `NOTIFY_WEBHOOK_URL` / `NOTIFY_ON` / `DASHBOARD_URL` | Delta notifications |
| `SECURITYTRAILS_API_KEY` / `OTX_API_KEY` / `HIBP_API_KEY` / `HUNTER_API_KEY` / `GITHUB_TOKEN` | Optional discovery sources |
| `LEAKCHECK_API_KEY` | Optional, paid. Enables the on-demand per-email LeakCheck lookup on breach findings; never used during scans |
| `INTELX_API_KEY` / `INTELX_API_URL` | Optional. IntelX: domain emails and which of them appear in leaks/pastes (breach report). On/off and email cap in Settings; free keys need `INTELX_API_URL=https://free.intelx.io` |

See [`.env.example`](.env.example) for the full annotated list.

## How it works

1. **Add a company** — give it a name; Sauron proposes candidate domains (crt.sh org match + LLM brainstorm), you confirm which ones are yours.
2. **Discover** — subdomains, DNS, reverse-IP neighbors, mobile apps, endpoints and technologies are inventoried as assets with first/last-seen timestamps.
3. **Scan** — deterministic modules and real tools assess every inventoried asset; findings are categorized (vulnerability / misconfiguration / exposure / info) and fingerprinted for remediation tracking.
4. **Monitor** — scheduled discovery and vulnerability scans run on their own cadences; dashboards show deltas, rating trends, compliance posture and remediation progress. SauronBot answers questions over all of it.

## Finding categories

Every finding has one **category** (what kind of problem it is) and one **severity** (how bad it is). The category decides how the score weighs it.

| Category | What it is | Examples | Weight in the score |
|---|---|---|---|
| **Vulnerability** | A known flaw in software, identified by a CVE, KEV entry or known template | outdated browser library with a CVE, a feed alert on a detected product, nuclei and KEV matches | 100 % |
| **Misconfiguration** | A hardening gap: something set up wrong, or a control that is missing | missing security headers, weak TLS, no SPF/DMARC, CORS and cookie flaws, a risky service open, no WAF/CDN fingerprint (medium) | 60 % |
| **Data/asset exposure** | Data or surface that is reachable and should not be, without being a software flaw | `.env` / `.git`, leaked secrets and breaches, public buckets, admin panels, source maps, API docs | by severity: 25 % low or medium, 60 % high, 100 % critical |
| **Info** | Neutral inventory or context | subdomains, technologies, the open-port list, a WAF detected, endpoint lists found in JS | never counts |

A leaked credential is not a "vulnerability" (nothing in the software is broken), but a *critical* exposure still weighs like one and still caps the letter grade. The full rules, per module, are in [SCORING.md](SCORING.md).

## License

**Apache License 2.0** — see [LICENSE](LICENSE). Copyright 2026 Carlos Ganoza.

The scanning tools bundled in the backend image keep their own licenses: nuclei, subfinder, httpx, katana and naabu are MIT (ProjectDiscovery); trufflehog is AGPL-3.0 — it is executed as an external CLI binary (mere aggregation), so its copyleft does not extend to Sauron.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for planned features and known follow-ups.

## Credits

Built by **Carlos Ganoza**.
