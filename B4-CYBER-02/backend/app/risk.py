"""Milestones 2, 3 and 5: enrichment, risk score and SLA rules."""
import json
import os
from datetime import datetime, timedelta, timezone

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "sample_data")

# Corporate SLA (days to fix) by severity.
SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


# --------------------------------------------------------- enrichment ----
_epss = None
_kev = None
_nvd = None


def nvd_cvss(cve):
    """CVSS v3.x base score from the local NVD lookup, or None.

    The lookup file sample_data/nvd_cvss.json is built from real NVD data with
    scripts/import_nvd.py. If the file does not exist, this simply returns None.
    """
    global _nvd
    if not cve:
        return None
    if _nvd is None:
        path = os.path.join(DATA_DIR, "nvd_cvss.json")
        _nvd = _load("nvd_cvss.json") if os.path.exists(path) else {}
    entry = _nvd.get(cve)
    return float(entry["cvss"]) if entry else None


def _load(name):
    with open(os.path.join(DATA_DIR, name), encoding="utf-8") as f:
        return json.load(f)


def epss_for(cve):
    """EPSS = probability (0-1) of exploitation in the next 30 days.

    Uses the bundled snapshot so the app runs offline. Set LIVE_ENRICH=1 to
    query the public FIRST.org API first and fall back to the snapshot.
    """
    global _epss
    if not cve:
        return 0.0
    if os.environ.get("LIVE_ENRICH") == "1":
        try:
            import httpx

            r = httpx.get(
                "https://api.first.org/data/v1/epss", params={"cve": cve}, timeout=10
            )
            data = r.json().get("data", [])
            if data:
                return float(data[0]["epss"])
        except Exception:
            pass
    if _epss is None:
        _epss = _load("epss_sample.json")
    return float(_epss.get(cve, 0.01))


def is_kev(cve) -> bool:
    """True if the CVE is in CISA's Known Exploited Vulnerabilities catalog."""
    global _kev
    if not cve:
        return False
    if _kev is None:
        _kev = set(_load("kev_sample.json"))
        if os.environ.get("LIVE_ENRICH") == "1":
            try:
                import httpx

                r = httpx.get(
                    "https://www.cisa.gov/sites/default/files/feeds/"
                    "known_exploited_vulnerabilities.json",
                    timeout=20,
                )
                _kev |= {v["cveID"] for v in r.json().get("vulnerabilities", [])}
            except Exception:
                pass
    return cve in _kev


# ------------------------------------------------------------ scoring ----
def risk_score(cvss: float, epss: float, kev: bool, criticality: int, exposed: bool) -> float:
    """Risk 0-100.

    CVSS v3.1 base score     up to 40  (cvss / 10 * 40)
    EPSS probability         up to 25  (epss * 25)
    CISA KEV (exploited now) 20
    asset criticality 1-5    up to 10  (criticality / 5 * 10)
    internet exposed         5
    """
    score = (
        min(cvss, 10.0) / 10 * 40
        + min(epss, 1.0) * 25
        + (20 if kev else 0)
        + max(1, min(criticality, 5)) / 5 * 10
        + (5 if exposed else 0)
    )
    return round(min(score, 100.0), 1)


def severity_from_risk(score: float) -> str:
    if score >= 75:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def sla_due(first_seen: str, severity: str) -> str:
    return iso(parse_iso(first_seen) + timedelta(days=SLA_DAYS[severity]))


def sla_status(f: dict, at=None) -> str:
    """met | breached_closed | on_track | at_risk | breached"""
    at = at or now()
    due = parse_iso(f["sla_due"])
    if f["status"] == "closed":
        closed = parse_iso(f["closed_at"]) if f.get("closed_at") else at
        return "met" if closed <= due else "breached_closed"
    if at > due:
        return "breached"
    window = due - parse_iso(f["first_seen"])
    remaining = due - at
    if remaining <= timedelta(days=2) or remaining <= window * 0.2:
        return "at_risk"
    return "on_track"
