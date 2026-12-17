# Architecture

Both projects share one pattern: **ingest -> normalize -> enrich/score -> workflow -> dashboard**.

## B4-CYBER-01 ThreatLens

```mermaid
flowchart LR
    OTX[AlienVault OTX / sample pulses] -->|feeds.py| N[Normalized IoCs]
    N -->|stix.py| S[STIX 2.1 objects]
    S --> DB[(SQLite: indicators)]
    FW[Firewall / proxy CSV logs] -->|correlate.py| C{Match IP / domain}
    DB --> C
    C -->|enrich.py: actor, ATT&CK, confidence| A[(alerts)]
    A --> API[FastAPI]
    DB --> API
    API -->|/taxii2, /stix/bundle| T[TAXII-style consumers]
    API -->|/blocklist| F[Firewall poll]
    API --> UI[React dashboard]
    UI -->|assign / investigate / close + notes| API
```

| Module | Milestone | Responsibility |
|---|---|---|
| `feeds.py` | 1 | Fetch OTX pulses (live or sample), flatten to indicators, merge sources |
| `stix.py` | 2 | Build STIX 2.1 Indicator / Vulnerability objects and bundles |
| `correlate.py` | 3 | Parse CSV logs, match destination IP/domain to indicators, deduplicate alerts |
| `enrich.py` | 4 | Actor profile, ATT&CK technique names, confidence score, severity |
| `main.py` | 5, 6 | REST API: cases (assign/investigate/close/notes), blocklist, dashboard stats |

**Confidence score:** base by type (IP 60, domain 55, SHA-256 70, CVE 50), +10 per additional independent pulse reporting it (max +20), +10 if attributed to a known actor, capped at 100. Severity: >=90 critical, >=75 high, >=55 medium, else low.

**Case workflow:** `new -> investigating -> closed`. Closing requires a resolution. Notes are kept per alert.

### API summary
| Method | Path | Purpose |
|---|---|---|
| POST | `/feeds/ingest?source=sample\|otx` | Ingest CTI feed |
| GET | `/indicators` | List IoCs |
| GET | `/taxii2/`, `/taxii2/threatlens/collections/`, `/taxii2/threatlens/collections/indicators/objects/` | TAXII 2.1-style discovery and STIX objects |
| POST | `/logs/ingest` (`{"csv": "..."}`), `/logs/ingest-sample` | Correlate logs |
| GET | `/alerts`, `/alerts/{id}` | Alert queue and case detail |
| PATCH | `/alerts/{id}` | Assign / change status / resolution |
| POST | `/alerts/{id}/notes` | Add investigation note |
| GET | `/blocklist` | Plain-text IP blocklist |
| GET | `/dashboard/stats` | Dashboard data |

## B4-CYBER-02 VulnTrack

```mermaid
flowchart LR
    T[Trivy JSON] --> P
    O[OpenVAS CSV] --> P
    Z[OWASP ZAP JSON] --> P
    G[Semgrep JSON] --> P
    P[connectors.py: normalize] --> D{service.ingest: fingerprint}
    D -->|new| F[(findings)]
    D -->|duplicate: merge scanners| F
    E[EPSS + CISA KEV] --> R[risk.py: score]
    AS[(assets: criticality, exposure, owner)] --> R
    F --> R
    R -->|critical / high| TK[(tickets -> asset owner)]
    R -->|SLA due date| SLA[SLA tracker + escalations]
    F --> API[FastAPI] --> UI[React portal: gauge, burn-down, heat map]
```

**Deduplication:** fingerprint = SHA-1 of `asset | CVE` (or `asset | title` when there is no CVE). The same flaw reported by two scanners becomes one finding listing both scanners; the higher CVSS is kept.

**Risk score (0-100):** CVSS/10 x 40 + EPSS x 25 + 20 if in CISA KEV + criticality/5 x 10 + 5 if internet-exposed.
Severity: >=75 critical, >=55 high, >=35 medium, else low.

**SLA:** critical 7 days, high 30, medium 90, low 180, counted from `first_seen`. Status is `on_track`, `at_risk` (<= 2 days or <= 20% of window left), `breached`, or when closed `met` / `breached_closed`. `/sla/escalations` returns at-risk (warn owner) and breached (escalate to management) findings.

**Tickets:** an internal ticket is opened automatically for critical/high findings, assigned to the asset owner, and closed when the finding is closed.

### API summary
| Method | Path | Purpose |
|---|---|---|
| POST | `/scans/{trivy\|openvas\|zap\|semgrep}` (`{"raw": "..."}`) | Ingest scan output |
| POST | `/demo/load` | Load bundled sample assets and scans |
| GET/POST | `/assets` | Asset inventory (POST rescoring all findings) |
| GET | `/findings` | Prioritised findings |
| PATCH | `/findings/{id}` | open / in_progress / closed |
| GET | `/tickets` | Remediation tickets |
| GET | `/sla/escalations` | At-risk and breached findings |
| GET | `/dashboard/summary`, `/burndown`, `/heatmap` | Portal data |
