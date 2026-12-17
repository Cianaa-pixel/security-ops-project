"""Loads bundled sample data so the dashboards have something to show."""
import json
import os
from datetime import timedelta

from . import connectors, risk, service

DATA = os.path.join(os.path.dirname(os.path.dirname(__file__)), "sample_data")

SAMPLE_SCANS = [
    ("trivy", "trivy_sample.json"),
    ("openvas", "openvas_sample.csv"),
    ("zap", "zap_sample.json"),
    ("semgrep", "semgrep_sample.json"),
]


def _read(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        return f.read()


def load(conn) -> dict:
    # 1. asset inventory (criticality, exposure, owner)
    for a in json.loads(_read("assets.json")):
        service.upsert_asset(conn, a["name"], a["criticality"], a["internet_exposed"], a["owner"])

    # 2. every scanner's sample output
    totals = {"received": 0, "new_findings": 0, "duplicates_merged": 0, "tickets_opened": 0}
    for scanner, filename in SAMPLE_SCANS:
        res = service.ingest(conn, connectors.parse(scanner, _read(filename)))
        for k in totals:
            totals[k] += res[k]

    # 3. DEMO ONLY: spread first_seen dates over the last ~40 days and close
    #    some findings so the burn-down chart and SLA gauges show variety.
    now = risk.now()
    for r in conn.execute("SELECT id FROM findings ORDER BY id").fetchall():
        fid = r["id"]
        first = now - timedelta(days=(fid * 7) % 40, hours=fid)
        conn.execute("UPDATE findings SET first_seen=? WHERE id=?", (risk.iso(first), fid))
        if fid % 4 == 0:
            closed = first + timedelta(days=(fid % 9) + 1)
            if closed < now:
                conn.execute(
                    "UPDATE findings SET status='closed', closed_at=? WHERE id=?",
                    (risk.iso(closed), fid),
                )
                conn.execute("UPDATE tickets SET status='closed' WHERE finding_id=?", (fid,))
        service.score_finding(conn, fid)  # recompute SLA due from the new first_seen
    conn.commit()
    return totals
