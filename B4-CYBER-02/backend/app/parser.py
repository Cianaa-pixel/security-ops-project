def parse_trivy(report: dict) -> list[dict]:
    findings = []
    for result in report.get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            findings.append({
                "asset": result.get("Target"),
                "cve": v["VulnerabilityID"],
                "package": v.get("PkgName"),
                "installed": v.get("InstalledVersion"),
                "fixed": v.get("FixedVersion"),
                "severity": v.get("Severity", "UNKNOWN"),
            })
    return findings