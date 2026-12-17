"""Milestone 1: scanner connectors.

Each parser converts one scanner's output into the same normalized shape:
    {asset, cve, title, cvss, scanner}
"""
import csv
import io
import json

# OWASP ZAP risk codes (0-3) carry no CVSS, so we map them to a representative score.
ZAP_RISK_TO_CVSS = {0: 0.0, 1: 3.5, 2: 5.5, 3: 8.0}


def parse_trivy(data: dict) -> list:
    """Container scanner. Trivy JSON: Results[].Vulnerabilities[]."""
    asset = data.get("ArtifactName", "unknown")
    out = []
    for res in data.get("Results", []):
        for v in res.get("Vulnerabilities") or []:
            score = 0.0
            for src in (v.get("CVSS") or {}).values():
                if src.get("V3Score"):
                    score = max(score, float(src["V3Score"]))
            out.append(
                {
                    "asset": asset,
                    "cve": v.get("VulnerabilityID"),
                    "title": v.get("Title") or v.get("VulnerabilityID"),
                    "cvss": score,
                    "scanner": "trivy",
                }
            )
    return out


def parse_zap(data: dict) -> list:
    """DAST scanner. ZAP JSON report: site[].alerts[]. Usually has no CVE."""
    out = []
    for site in data.get("site", []):
        asset = site.get("@host") or site.get("@name", "unknown")
        for a in site.get("alerts", []):
            risk = int(a.get("riskcode", 0))
            out.append(
                {
                    "asset": asset,
                    "cve": None,
                    "title": a.get("name", "ZAP alert"),
                    "cvss": ZAP_RISK_TO_CVSS.get(risk, 0.0),
                    "scanner": "zap",
                }
            )
    return out


def parse_openvas_csv(text: str) -> list:
    """Network/host scanner. OpenVAS CSV export: Hostname, NVT Name, CVEs, CVSS."""
    out = []
    for row in csv.DictReader(io.StringIO(text.strip())):
        cves = [c.strip() for c in (row.get("CVEs") or "").split(",") if c.strip()]
        out.append(
            {
                "asset": row.get("Hostname") or row.get("IP", "unknown"),
                "cve": cves[0] if cves else None,
                "title": row.get("NVT Name", "OpenVAS finding"),
                "cvss": float(row.get("CVSS") or 0),
                "scanner": "openvas",
            }
        )
    return out


def parse_semgrep(data: dict) -> list:
    """SAST scanner. Semgrep JSON: results[]. Asset = repo name."""
    asset = data.get("repo", "unknown-repo")
    sev_to_cvss = {"INFO": 2.0, "WARNING": 5.0, "ERROR": 7.5}
    out = []
    for r in data.get("results", []):
        sev = r.get("extra", {}).get("severity", "INFO")
        out.append(
            {
                "asset": asset,
                "cve": None,
                "title": r.get("check_id", "semgrep finding"),
                "cvss": sev_to_cvss.get(sev, 2.0),
                "scanner": "semgrep",
            }
        )
    return out


PARSERS = {
    "trivy": lambda raw: parse_trivy(json.loads(raw)),
    "zap": lambda raw: parse_zap(json.loads(raw)),
    "openvas": parse_openvas_csv,
    "semgrep": lambda raw: parse_semgrep(json.loads(raw)),
}


def parse(scanner: str, raw: str) -> list:
    if scanner not in PARSERS:
        raise ValueError(f"Unsupported scanner '{scanner}'. Use one of {sorted(PARSERS)}")
    return PARSERS[scanner](raw)
