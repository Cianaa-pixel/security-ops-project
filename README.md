# security-ops-project

ThreatLens: Detects threats in security logs and manages investigations.
VulnTrack: Prioritises vulnerabilities and tracks their fixes.

| Folder | Project |
|---|---|
| [`B4-CYBER-01`](B4-CYBER-01) | **ThreatLens**: threat-intelligence ingestion, STIX/TAXII, IoC correlation, enrichment, case management, dashboard |
| [`B4-CYBER-02`](B4-CYBER-02) | **VulnTrack**: scanner aggregation, de-duplication, risk-based prioritisation, ticketing, SLA tracking, portal |

Stack: Python 3.11+, FastAPI, SQLite, React (Vite), Docker. Architecture diagrams and API tables: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
Each project folder has its own README with run steps and a milestone map.

## Run both with Docker
```bash
docker compose up --build
```
- ThreatLens UI http://localhost:5173 (API docs http://localhost:8000/docs)
- VulnTrack UI http://localhost:5174 (API docs http://localhost:8001/docs)

## Run locally
See [`B4-CYBER-01/README.md`](B4-CYBER-01/README.md) and [`B4-CYBER-02/README.md`](B4-CYBER-02/README.md).

## Demo flow
- **ThreatLens:** click *Ingest CTI feed*, then *Correlate firewall logs*; open an alert, assign it, add a note, close it with a resolution. Also try `/blocklist` and `/stix/bundle` on the API.
- **VulnTrack:** click *Load demo scans*; see duplicates merged, findings sorted by risk, tickets per owner, the SLA gauge, burn-down and heat map; close a finding.

## Tests
```bash
cd B4-CYBER-01/backend && pytest -q    # 5 tests
cd B4-CYBER-02/backend && pytest -q    # 7 tests
```

## Known limitations / deviations from the brief
- **Datastore is SQLite**, not Elastic/OpenSearch (ThreatLens) or PostgreSQL (VulnTrack), to keep setup simple. Data access is isolated in `db.py` / `service.py` so it can be swapped later.
- **Bundled data is small and hand-made.** The real datasets (Splunk BOTS v2, NVD) are not in the repo because of their size. Each project's `datasets/README.md` explains how to download them, and `convert_bots_export.py` / `import_nvd.py` load them. These scripts are tested only on small hand-made examples, not on the full datasets.
- **MISP, Sigma rules, Wazuh/Sysmon and Jira/GitHub ticketing are not implemented.** Tickets are internal.
- EPSS and CISA KEV use bundled snapshots by default; `LIVE_ENRICH=1` queries FIRST.org and CISA (not covered by tests). NVD scores come from an import script, not live API calls.
- Threat actor profiles and ATT&CK names are a small local table, not the full MITRE dataset.
- No authentication; CORS is open. VulnTrack's demo loader back-dates some findings so the charts have data.

## How this was built
<!-- Edit this section so it is accurate for you: say which parts you wrote yourself and which were generated with an AI assistant. -->
This project was developed with the help of an AI assistant (Claude). The first VulnTrack prototype (Trivy upload and EPSS enrichment) was written earlier by the repository owner.
