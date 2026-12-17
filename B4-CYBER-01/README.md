# B4-CYBER-01: ThreatLens

Threat-intelligence platform: ingests CTI feeds, standardises indicators to STIX 2.1, correlates firewall/proxy logs against them, enriches matches, and manages alerts as investigation cases.

## Layout
```
backend/    FastAPI API (app/), tests/, sample_data/
frontend/   React (Vite) dashboard
screenshots/  add your screenshots here
```

## Run
```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --port 8000                       # API docs: http://localhost:8000/docs
```
```bash
cd frontend
npm install
npm run dev                                            # http://localhost:5173
```
In the dashboard click **Ingest CTI feed**, then **Correlate firewall logs**.

## Tests
```bash
cd backend && pytest -q
```

## Milestones
| # | Milestone | Where |
|---|---|---|
| 1 | Ingest CTI feeds (AlienVault OTX; sample or live with `OTX_API_KEY`) | `app/feeds.py` |
| 2 | STIX 2.1 + TAXII-style endpoints | `app/stix.py`, `/taxii2/...`, `/stix/bundle` |
| 3 | Correlate firewall/proxy logs with IoCs | `app/correlate.py` |
| 4 | Enrichment: actor profile, ATT&CK, confidence | `app/enrich.py` |
| 5 | Case workflow: assign, investigate, close, notes | `PATCH /alerts/{id}`, `POST /alerts/{id}/notes` |
| 6 | Dashboard: IoC telemetry, actor map, blocklist | `frontend/`, `/blocklist`, `/dashboard/stats` |

## Dataset
Splunk BOTS v2 is supported through an export + convert step. See [`datasets/README.md`](datasets/README.md) and `backend/scripts/convert_bots_export.py`. `POST /feeds/custom` adds your own IoCs.

## Limitations
SQLite instead of Elastic/OpenSearch; the bundled sample data is hand-made (BOTS v2 must be downloaded and exported by you); MISP, Sigma rules and Wazuh are not implemented; no authentication. See the root README for the full list.
**Live demos**
- ThreatLens: https://YOUR-THREATLENS.vercel.app
(Free hosting: the first load can take about a minute, and data resets on restart. Click the demo buttons first.)
