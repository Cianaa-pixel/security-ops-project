import httpx


def fetch_epss(cves: list[str]) -> dict[str, float]:
    r = httpx.get(
        "https://api.first.org/data/v1/epss",
        params={"cve": ",".join(cves)},
        timeout=20,
    )
    r.raise_for_status()
    return {row["cve"]: float(row["epss"]) for row in r.json().get("data", [])}


def fetch_cvss(cve: str) -> float | None:
    r = httpx.get(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": cve},
        timeout=30,
    )
    r.raise_for_status()
    vulns = r.json().get("vulnerabilities", [])
    if not vulns:
        return None
    metrics = vulns[0]["cve"].get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30"):
        if key in metrics:
            return metrics[key][0]["cvssData"]["baseScore"]
    return None