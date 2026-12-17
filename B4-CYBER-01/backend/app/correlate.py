"""Milestone 3 + 4: match firewall/proxy logs against indicators and enrich."""
import csv
import io
import json

from . import enrich, stix

LOG_FIELDS = ["timestamp", "src_ip", "dest_ip", "dest_domain", "action", "bytes"]


def parse_logs(text: str) -> list:
    """Parse CSV firewall/proxy logs into normalized event dicts."""
    reader = csv.DictReader(io.StringIO(text.strip()))
    events = []
    for row in reader:
        events.append(
            {
                "timestamp": (row.get("timestamp") or "").strip(),
                "src_ip": (row.get("src_ip") or "").strip(),
                "dest_ip": (row.get("dest_ip") or "").strip().lower(),
                "dest_domain": (row.get("dest_domain") or "").strip().lower(),
                "action": (row.get("action") or "").strip(),
                "bytes": int(row.get("bytes") or 0),
            }
        )
    return events


def correlate(conn, events: list) -> dict:
    """Create one alert per (indicator, source host, destination).

    Repeated hits on the same triple are ignored so analysts are not
    flooded with duplicate alerts.
    """
    rows = conn.execute(
        "SELECT * FROM indicators WHERE type IN ('ipv4','domain')"
    ).fetchall()
    index = {(r["type"], r["value"]): r for r in rows}

    created = 0
    for ev in events:
        for kind, value in (("ipv4", ev["dest_ip"]), ("domain", ev["dest_domain"])):
            if not value:
                continue
            ind = index.get((kind, value))
            if not ind:
                continue
            cur = conn.execute(
                """INSERT OR IGNORE INTO alerts
                   (indicator_id, indicator_type, indicator_value, src_ip, dest,
                    log_time, severity, confidence, actor, techniques, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    ind["id"],
                    kind,
                    value,
                    ev["src_ip"],
                    value,
                    ev["timestamp"],
                    enrich.severity(ind["confidence"]),
                    ind["confidence"],
                    ind["actor"],
                    ind["techniques"],
                    stix.now_iso(),
                ),
            )
            created += cur.rowcount
    conn.commit()
    return {"events_processed": len(events), "alerts_created": created}


def alert_out(row) -> dict:
    """Shape an alert row for the API, adding actor profile + ATT&CK names."""
    d = dict(row)
    ids = json.loads(d.get("techniques") or "[]")
    d["techniques"] = enrich.technique_details(ids)
    d["actor_profile"] = enrich.actor_profile(d.get("actor"))
    return d
