#!/usr/bin/env python3
"""Convert a CSV exported from Splunk (BOTS v2) into the ThreatLens log format.

ThreatLens expects:  timestamp,src_ip,dest_ip,dest_domain,action,bytes

Usage:
    python scripts/convert_bots_export.py export.csv -o bots_logs.csv

Column names differ between BOTS sourcetypes (stream:http, stream:dns,
suricata, firewall...), so each output column accepts several aliases.
The report printed at the end shows which input column was used for each
field. If a field shows "(none)", check your export header and adjust ALIASES.
"""
import argparse
import csv
import io
import re
import sys

ALIASES = {
    "timestamp": ["timestamp", "_time", "time"],
    "src_ip": ["src_ip", "src", "source_ip", "client_ip"],
    "dest_ip": ["dest_ip", "dest", "dst_ip", "destination_ip", "server_ip"],
    "dest_domain": ["dest_domain", "site", "dest_host", "query", "domain",
                    "url_domain", "hostname", "host"],
    "action": ["action"],
}
BYTES_COLUMNS = ["bytes", "bytes_out", "bytes_in"]
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
DENY_WORDS = {"deny", "denied", "block", "blocked", "drop", "dropped", "reject"}


def pick(header, names):
    lowered = {h.lower(): h for h in header}
    for n in names:
        if n in lowered:
            return lowered[n]
    return None


def clean_host(value: str) -> str:
    v = (value or "").strip().lower()
    v = re.sub(r"^[a-z]+://", "", v)
    v = v.split("/")[0]
    return v.split(":")[0].rstrip(".")


def convert(text: str):
    reader = csv.DictReader(io.StringIO(text))
    header = reader.fieldnames or []
    cols = {k: pick(header, v) for k, v in ALIASES.items()}
    byte_cols = [c for c in (pick(header, [b]) for b in BYTES_COLUMNS) if c]

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["timestamp", "src_ip", "dest_ip", "dest_domain", "action", "bytes"])
    rows = skipped = 0
    for row in reader:
        src = (row.get(cols["src_ip"]) or "").strip() if cols["src_ip"] else ""
        dest_ip = (row.get(cols["dest_ip"]) or "").strip() if cols["dest_ip"] else ""
        domain = clean_host(row.get(cols["dest_domain"])) if cols["dest_domain"] else ""
        if IPV4.match(domain):          # "site" sometimes holds a bare IP
            dest_ip, domain = dest_ip or domain, ""
        if not src or not (dest_ip or domain):
            skipped += 1
            continue
        action_raw = (row.get(cols["action"]) or "").strip().lower() if cols["action"] else ""
        action = "deny" if action_raw in DENY_WORDS else "allow"
        total = 0
        for c in byte_cols:
            try:
                total += int(float(row.get(c) or 0))
            except ValueError:
                pass
        ts = (row.get(cols["timestamp"]) or "").strip() if cols["timestamp"] else ""
        writer.writerow([ts, src, dest_ip, domain, action, total])
        rows += 1
    report = {"rows_converted": rows, "rows_skipped": skipped,
              "columns_used": {k: (v or "(none)") for k, v in cols.items()},
              "bytes_columns": byte_cols}
    return out.getvalue(), report


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("input", help="CSV exported from Splunk")
    p.add_argument("-o", "--output", default="bots_logs.csv")
    args = p.parse_args()
    with open(args.input, encoding="utf-8-sig", newline="") as f:
        text = f.read()
    converted, report = convert(text)
    with open(args.output, "w", encoding="utf-8", newline="") as f:
        f.write(converted)
    print(f"Wrote {args.output}")
    for k, v in report.items():
        print(f"  {k}: {v}")
    if not report["rows_converted"]:
        sys.exit("No rows converted - check the column report above.")


if __name__ == "__main__":
    main()
