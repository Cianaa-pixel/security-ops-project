# B4-CYBER-02: VulnTrack

Vulnerability management platform: aggregates scanner findings, removes duplicates, ranks them by real-world risk, opens remediation tickets, and tracks SLA deadlines.

## Layout
```
backend/    FastAPI API (app/), tests/, sample_data/
frontend/   React (Vite) portal
sample_data/trivy.json   original Trivy sample from the first prototype
screenshots/             add your screenshots here
```

## Run
```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --port 8001                       # API docs: http://localhost:8001/docs
```
```bash
cd frontend
npm install
npm run dev                                            # http://localhost:5174
```
In the portal click **Load demo scans**.

## Tests
```bash
cd backend && pytest -q
```

## Milestones
| # | Milestone | Where |
|---|---|---|
| 1 | Connectors: Trivy, OpenVAS (CSV), OWASP ZAP, Semgrep | `app/connectors.py`, `POST /scans/{scanner}` |
| 2 | Deduplicate across scanners; CVSS + EPSS | `app/service.py` (`fingerprint`, `ingest`), `app/risk.py` |
| 3 | Risk score: asset criticality, internet exposure, CISA KEV | `app/risk.py` (`risk_score`) |
| 4 | Remediation tickets assigned to asset owners (internal) | `service.ensure_ticket`, `GET /tickets` |
| 5 | SLA tracking (7/30/90/180 days) + escalations | `risk.sla_status`, `GET /sla/escalations` |
| 6 | Portal: SLA gauge, burn-down, risk heat map | `frontend/`, `/dashboard/*` |

**Risk score (0-100):** CVSS/10 x 40 + EPSS x 25 + 20 if in CISA KEV + criticality/5 x 10 + 5 if internet-exposed.

## Dataset
NVD CVSS scores via `backend/scripts/import_nvd.py`. See [`datasets/README.md`](datasets/README.md).

## Limitations
SQLite instead of PostgreSQL; internal tickets instead of Jira/GitHub; EPSS/KEV use bundled snapshots unless `LIVE_ENRICH=1`; NVD data is imported with a script, not fetched live by the app; no authentication. See the root README for the full list.
**Live demos**
- ThreatLens: https://YOUR-THREATLENS.vercel.app
- VulnTrack: https://YOUR-VULNTRACK.vercel.app
(Free hosting: the first load can take about a minute, and data resets on restart. Click the demo buttons first.)