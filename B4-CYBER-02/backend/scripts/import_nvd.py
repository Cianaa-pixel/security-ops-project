#!/usr/bin/env python3
"""Build VulnTrack's local NVD lookup (sample_data/nvd_cvss.json) from NVD JSON.

Accepts either NVD format:
  * CVE API 2.0 JSON   -> {"vulnerabilities": [{"cve": {...}}]}
  * legacy 1.1 feeds   -> {"CVE_Items": [...]}     (also works on .json.gz)

Usage (run on your own machine, where NVD is reachable):
    python scripts/import_nvd.py nvdcve-*.json [more files] -o sample_data/nvd_cvss.json
    python scripts/import_nvd.py --fetch CVE-2021-44228 CVE-2020-1472 -o sample_data/nvd_cvss.json

Output maps CVE id -> {"cvss": <v3.x base score>, "severity": ..., "description": ...}.
Existing entries in the output file are kept and updated.
"""
import argparse
import gzip
import json
import os
import sys


def _load(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as f:
        return json.load(f)


def _english(descs):
    for d in descs or []:
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def _best_v3(metrics):
    """Prefer v3.1, then v3.0. Returns (score, severity) or None."""
    for key in ("cvssMetricV31", "cvssMetricV30"):
        for m in metrics.get(key, []):
            data = m.get("cvssData", {})
            if "baseScore" in data:
                return float(data["baseScore"]), data.get("baseSeverity", m.get("baseSeverity", ""))
    return None


def parse(doc: dict) -> dict:
    out = {}
    for v in doc.get("vulnerabilities", []):                      # API 2.0
        cve = v.get("cve", {})
        got = _best_v3(cve.get("metrics", {}))
        if cve.get("id") and got:
            out[cve["id"]] = {"cvss": got[0], "severity": got[1],
                              "description": _english(cve.get("descriptions"))}
    for item in doc.get("CVE_Items", []):                         # legacy 1.1
        cve_id = item.get("cve", {}).get("CVE_data_meta", {}).get("ID")
        v3 = item.get("impact", {}).get("baseMetricV3", {})
        if cve_id and "cvssV3" in v3:
            desc = ""
            for d in item["cve"].get("description", {}).get("description_data", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
            out[cve_id] = {"cvss": float(v3["cvssV3"]["baseScore"]),
                           "severity": v3["cvssV3"].get("baseSeverity", ""),
                           "description": desc}
    return out


def fetch(cve_ids):
    import httpx
    merged = {}
    for cve in cve_ids:
        r = httpx.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                      params={"cveId": cve}, timeout=30)
        r.raise_for_status()
        merged.update(parse(r.json()))
    return merged


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("files", nargs="*", help="NVD JSON / JSON.gz files")
    p.add_argument("--fetch", nargs="+", metavar="CVE", help="fetch these CVEs from the NVD API")
    p.add_argument("-o", "--output", default="sample_data/nvd_cvss.json")
    args = p.parse_args()
    if not args.files and not args.fetch:
        p.error("give NVD files or --fetch CVE ids")

    table = {}
    if os.path.exists(args.output):
        with open(args.output, encoding="utf-8") as f:
            table = json.load(f)
    for path in args.files:
        table.update(parse(_load(path)))
    if args.fetch:
        table.update(fetch(args.fetch))
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(dict(sorted(table.items())), f, indent=1)
    print(f"{args.output}: {len(table)} CVEs")


if __name__ == "__main__":
    sys.exit(main())
