# ThreatLens

[![CI](https://github.com/Amoghnaruto123/ThreatLens/actions/workflows/ci.yml/badge.svg)](https://github.com/Amoghnaruto123/ThreatLens/actions/workflows/ci.yml)

A cyber threat intelligence (CTI) platform for a Security Operations Centre. ThreatLens pulls indicators of compromise from six live intelligence feeds, enriches and scores them, correlates them with internal security events, and puts the result in front of analysts, incident responders, threat hunters and executives in real time.

Built end to end as an internship capstone from a product requirements document for "Sentinova ThreatLens".

![Alert queue](docs/screenshots/alert-queue.png)

## What it does

- **Aggregates** about 26,000 indicators (IPs, domains, URLs, file hashes, CVEs) from six feeds, normalised and de-duplicated, with per-feed provenance.
- **Enriches** IPs with geolocation and ASN (ip-api.com) and abuse reputation (AbuseIPDB), cached in Redis.
- **Scores** every indicator 0-100 with a documented, reproducible model, and explains every score point by point.
- **Alerts** through a configurable rule engine with a full lifecycle (new, acknowledged, in progress, resolved, closed).
- **Correlates** internal events (firewall, DNS, proxy, EDR) against known-bad indicators, including URL-to-domain matching.
- **Investigates** through incidents with an append-only, chronologically ordered timeline.
- **Streams** live updates over WebSocket with role-checked channels.
- **Hunts** with full-text and faceted search in Elasticsearch, pivoting and shareable hunt links.
- **Reports** with generated PDF threat reports and STIX 2.1 / CSV export for SIEM, firewall or TIP import.

| Incidents | Threat hunting |
|---|---|
| ![Incidents](docs/screenshots/incidents.png) | ![Threat hunting](docs/screenshots/threat-hunting.png) |

| Executive overview | Threat infrastructure map |
|---|---|
| ![Executive overview](docs/screenshots/executive.png) | ![Threat map](docs/screenshots/threat-map.png) |

## Architecture

```mermaid
flowchart LR
  feeds["6 threat feeds<br/>abuse.ch, CISA KEV, OpenPhish"] --> ingest["Ingestion<br/>normalise and de-duplicate"]
  ingest --> pg[("PostgreSQL<br/>system of record")]
  enrich["Enrichment<br/>ip-api, AbuseIPDB"] --> pg
  pg --> score["Scoring engine<br/>0-100 severity"]
  score --> pg
  pg --> es[("Elasticsearch<br/>search and facets")]
  events["Internal security events"] --> corr["Correlation"]
  corr --> pg
  pg --> rules["Alert rule engine"]
  rules --> redis[("Redis<br/>pub/sub, cache, sessions")]
  corr --> redis
  redis --> api["FastAPI<br/>REST, WebSocket, RBAC, audit"]
  api --- pg
  api --- es
  api --> ui["Next.js dashboards<br/>Analyst, Incidents, Hunting, Executive"]
  sched["APScheduler"] -.-> ingest
  sched -.-> enrich
  sched -.-> score
```

| Layer | Technology |
|---|---|
| Frontend | Next.js 16, React 19, TypeScript, Tailwind CSS 4, d3-geo |
| API | Python 3.14, FastAPI, Pydantic, SQLAlchemy 2, Alembic |
| Data | PostgreSQL 16, Elasticsearch 8, Redis 7 (all in Docker Compose) |
| Background jobs | APScheduler inside the API process |
| Reports and exports | fpdf2 (PDF), STIX 2.1 (validated with the OASIS stix2 library) |
| Quality and security | pytest (214 tests), Bandit, pip-audit, npm audit, ESLint, GitHub Actions, Dependabot |

## Intelligence sources

| Source | Provides | Polled |
|---|---|---|
| Feodo Tracker (abuse.ch) | Botnet command-and-control IPs | hourly |
| URLhaus (abuse.ch) | Malware distribution URLs | hourly |
| ThreatFox (abuse.ch) | IOCs linked to malware families | hourly |
| MalwareBazaar (abuse.ch) | Recent malware sample hashes | hourly |
| CISA KEV | Vulnerabilities exploited in the wild | daily |
| OpenPhish (community) | Phishing URLs | every 12 hours |

Enrichment: ip-api.com (geolocation, ASN, hosting flag) and AbuseIPDB (abuse confidence, within a self-imposed 900 checks a day).

## How scores are calculated

**Indicator severity (0-100)** adds five parts: source confidence (30), recency of the latest sighting or feed report (20), corroboration by several feeds (15), feed reputation (10) and indicator type (5), plus AbuseIPDB reputation (20) for checked IPs. Indicators without AbuseIPDB data are scored out of the other 80 points and scaled to 100, so missing enrichment is never a penalty. Bands: critical 80+, high 70+, medium 60+, low below 60. Every indicator has a `/score` endpoint that shows the exact breakdown.

**Headline risk (0-100)** adds exposure (50%: the worst known-bad indicator seen inside the network in the last 7 days), alert pressure (30%: open critical alerts) and incident load (20%: open incidents). A threat that has reached the network counts for more than a million that have not.

## Security design

- **Authentication:** Argon2 password hashing; short-lived JWT access tokens (15 min) and refresh tokens (7 days), each with a unique ID.
- **Sessions:** tokens live in `httpOnly`, `SameSite=Strict` cookies that page scripts cannot read; state-changing cookie requests must carry an anti-CSRF header.
- **Revocation:** logging out deny-lists the token IDs in Redis until they would have expired.
- **Brute-force protection:** 5 failed sign-ins per username (and 30 per IP) in 15 minutes returns HTTP 429.
- **Authorisation:** six roles with a permission matrix enforced on every endpoint and every WebSocket channel; denials are audited.
- **Audit:** every sign-in, change, export and download is recorded in an append-only audit log, enforced by database triggers and by grants.
- **Least privilege:** the API connects as `threatlens_app`, which cannot change the schema or edit audit and timeline rows; migrations run as the owner.
- **Real-time:** the browser opens the WebSocket with a single-use 30-second ticket, and the server closes the socket when the session expires.
- **Data handling:** TLP markings are carried into STIX exports; TLP:RED is excluded from exports and reports unless an administrator asks for it.
- **Integrity:** generated reports are stored with a SHA-256 hash that is re-checked on every download.
- **Supply chain:** Bandit, pip-audit and npm audit run on every push. The audit led to replacing python-jose (unpatched JWT forgery advisories) with PyJWT.
- **Hardening:** security headers on every response, CSV formula-injection guards, input validation at every API boundary.

## Getting started

Prerequisites: Docker Desktop, Python 3.12+, Node.js 20+, Git. Commands below are PowerShell.

```powershell
git clone https://github.com/Amoghnaruto123/ThreatLens.git
cd ThreatLens
Copy-Item .env.example .env        # then edit .env: passwords, JWT secret, API keys
docker compose up -d               # PostgreSQL, Redis, Elasticsearch

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
$env:PYTHONPATH = "backend"
alembic upgrade head               # build the schema
python -m app.seed                 # create roles and the admin user
python scripts\create_app_role.py  # least-privilege database role (recommended)
python -m app.feeds.run            # first load of all six feeds

uvicorn app.main:app --app-dir backend --port 8001
```

In a second terminal:

```powershell
cd frontend
npm install
npm run dev                        # http://localhost:3000
```

API documentation is served at http://127.0.0.1:8001/docs. Synthetic internal events for demos: `python -m app.events_demo 200`.

## Tests

```powershell
$env:PYTHONPATH = "backend"
pytest -q                          # 214 tests (needs the PostgreSQL container running)
bandit -r backend/app -ll
pip-audit
```

## Differences from the PRD

All **Must** functional requirements in the PRD are implemented, including hash reputation lookup with vendor verdicts (FR-12), domain analysis with RDAP age and hosting context (FR-11), and full-text, faceted search across both indicators and internal security events (FR-25).

What is not built is limited to Should/Could items and some non-functional targets.

Should / Could requirements not implemented:
- FR-04: TAXII 2.1 feed ingestion (the six feeds use their native APIs)
- FR-05: feed management UI (feeds are configured in code; status is available via the API)
- FR-08: configurable indicator TTL policy
- FR-09: indicator relationship graph
- FR-22: user-customisable dashboards
- FR-23: scheduled report generation (reports are generated on demand)
- FR-29

UI extras not built: notification tray, global search bar, light mode, MITRE ATT&CK overlay, incident containment checklist.

Non-functional gaps:
- NFR-08: test coverage is not measured (214 automated tests run in CI on every push)
- NFR-11: only the data services (PostgreSQL, Redis, Elasticsearch) are containerised; the API and frontend run locally
- No metrics endpoint and no load testing
## Future work

- Move data fetching to TanStack Query (removes the remaining effect-based fetches flagged by the React compiler lint rules).
- TAXII 2.1 client and server, MISP integration.
- Single sign-on (OIDC) and a strict Content Security Policy for production.
- Analyst-feedback-driven score tuning.

## Acknowledgements

Threat data from abuse.ch (Feodo Tracker, URLhaus, ThreatFox, MalwareBazaar), CISA, OpenPhish and AbuseIPDB; geolocation from ip-api.com; world map outlines from Natural Earth via world-atlas. Each source's terms of use apply to its data.
