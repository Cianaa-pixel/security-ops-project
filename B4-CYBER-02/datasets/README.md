# Dataset: NIST National Vulnerability Database (NVD)

Source: https://nvd.nist.gov/vuln/data-feeds

VulnTrack uses NVD for the official **CVSS v3.x base score**. When a scanner reports no score for a CVE (for example an OpenVAS row with CVSS 0), the score is looked up from `backend/sample_data/nvd_cvss.json`. If that file is absent the lookup is skipped and scanner scores are used.

## Build the lookup from real NVD data
Run on your own machine (NVD must be reachable):

```bash
cd B4-CYBER-02/backend
# A) from downloaded NVD JSON files (CVE API 2.0 JSON or legacy 1.1 feeds, .json or .json.gz)
python scripts/import_nvd.py nvdcve-*.json -o sample_data/nvd_cvss.json

# B) or fetch just the CVEs you need through the NVD API
pip install httpx
python scripts/import_nvd.py --fetch CVE-2021-44228 CVE-2020-1472 CVE-2017-0144 -o sample_data/nvd_cvss.json
```
`backend/sample_data/nvd_api2_excerpt.json` is a tiny hand-made file in the API 2.0 layout, only for testing the importer.

Check the NVD page for which feed formats are currently offered; the importer accepts both layouts above. Full yearly feeds are large, so keep them out of Git (`.gitignore` excludes `datasets/raw/`).
