"""Business logic: dedup/merge, scoring, ticketing, dashboards."""
import hashlib
import json
from datetime import timedelta

from . import risk


def fingerprint(f: dict) -> str:
    """Identity of a finding. CVE findings are identified by asset + CVE so
    the same flaw reported by two scanners merges; others by asset + title."""
    key = f"{f['asset'].lower()}|{(f['cve'] or f['title']).lower()}"
    return hashlib.sha1(key.encode()).hexdigest()


def upsert_asset(conn, name, criticality=None, exposed=None, owner=None):
    row = conn.execute("SELECT * FROM assets WHERE name=?", (name,)).fetchone()
    if row:
        conn.execute(
            "UPDATE assets SET criticality=?, internet_exposed=?, owner=? WHERE id=?",
            (
                criticality if criticality is not None else row["criticality"],
                int(exposed) if exposed is not None else row["internet_exposed"],
                owner if owner is not None else row["owner"],
                row["id"],
            ),
        )
        return row["id"]
    cur = conn.execute(
        "INSERT INTO assets (name, criticality, internet_exposed, owner) VALUES (?,?,?,?)",
        (name, criticality or 3, int(bool(exposed)), owner or "unassigned"),
    )
    return cur.lastrowid


def score_finding(conn, finding_id: int) -> None:
    """(Re)compute EPSS/KEV/risk/severity/SLA for a finding."""
    f = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    a = conn.execute("SELECT * FROM assets WHERE id=?", (f["asset_id"],)).fetchone()
    epss = risk.epss_for(f["cve"])
    kev = risk.is_kev(f["cve"])
    cvss = f["cvss"]
    if not cvss:  # scanner gave no score -> use the official NVD v3.x score if we have one
        cvss = risk.nvd_cvss(f["cve"]) or 0.0
    score = risk.risk_score(cvss, epss, kev, a["criticality"], bool(a["internet_exposed"]))
    sev = risk.severity_from_risk(score)
    due = risk.sla_due(f["first_seen"], sev)
    conn.execute(
        "UPDATE findings SET cvss=?, epss=?, kev=?, risk=?, severity=?, sla_due=? WHERE id=?",
        (cvss, epss, int(kev), score, sev, due, finding_id),
    )


def ensure_ticket(conn, finding_id: int) -> bool:
    """Milestone 4: open an internal remediation ticket for critical/high findings."""
    f = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    if f["severity"] not in ("critical", "high") or f["status"] == "closed":
        return False
    if conn.execute("SELECT 1 FROM tickets WHERE finding_id=?", (finding_id,)).fetchone():
        return False
    a = conn.execute("SELECT * FROM assets WHERE id=?", (f["asset_id"],)).fetchone()
    body = (
        f"Asset: {a['name']} (criticality {a['criticality']}/5, "
        f"{'internet-exposed' if a['internet_exposed'] else 'internal'})\n"
        f"Finding: {f['title']}\n"
        f"CVE: {f['cve'] or 'n/a'}  CVSS: {f['cvss']}  EPSS: {f['epss']:.2f}  "
        f"Known exploited (KEV): {'yes' if f['kev'] else 'no'}\n"
        f"Risk score: {f['risk']} ({f['severity']})\n"
        f"Reported by: {', '.join(json.loads(f['scanners']))}\n"
        f"Fix by: {f['sla_due']}"
    )
    conn.execute(
        "INSERT INTO tickets (finding_id, title, body, assignee, created_at) VALUES (?,?,?,?,?)",
        (
            finding_id,
            f"[{f['severity'].upper()}] {f['title']} on {a['name']}",
            body,
            a["owner"],
            risk.iso(risk.now()),
        ),
    )
    return True


def ingest(conn, normalized: list) -> dict:
    """Milestone 2: merge duplicates across scanners/scans, then score + ticket."""
    created = merged = 0
    touched = set()
    ts = risk.iso(risk.now())
    for n in normalized:
        asset_id = upsert_asset(conn, n["asset"])
        fp = fingerprint(n)
        row = conn.execute("SELECT * FROM findings WHERE fingerprint=?", (fp,)).fetchone()
        if row:
            scanners = sorted(set(json.loads(row["scanners"])) | {n["scanner"]})
            conn.execute(
                "UPDATE findings SET scanners=?, cvss=?, last_seen=? WHERE id=?",
                (json.dumps(scanners), max(row["cvss"], n["cvss"]), ts, row["id"]),
            )
            fid = row["id"]
            merged += 1
        else:
            cur = conn.execute(
                """INSERT INTO findings
                   (fingerprint, asset_id, cve, title, scanners, cvss,
                    first_seen, last_seen, sla_due)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (fp, asset_id, n["cve"], n["title"], json.dumps([n["scanner"]]),
                 n["cvss"], ts, ts, ts),
            )
            fid = cur.lastrowid
            created += 1
        touched.add(fid)
    tickets = 0
    for fid in touched:
        score_finding(conn, fid)
        tickets += ensure_ticket(conn, fid)
    conn.commit()
    return {
        "received": len(normalized),
        "new_findings": created,
        "duplicates_merged": merged,
        "tickets_opened": tickets,
    }


def rescore_all(conn) -> int:
    ids = [r["id"] for r in conn.execute("SELECT id FROM findings WHERE status!='closed'")]
    for fid in ids:
        score_finding(conn, fid)
        ensure_ticket(conn, fid)
    conn.commit()
    return len(ids)


def finding_out(conn, row) -> dict:
    d = dict(row)
    d["scanners"] = json.loads(d["scanners"])
    d["kev"] = bool(d["kev"])
    d["sla_status"] = risk.sla_status(d)
    a = conn.execute("SELECT * FROM assets WHERE id=?", (d["asset_id"],)).fetchone()
    d["asset"] = a["name"]
    d["owner"] = a["owner"]
    t = conn.execute("SELECT id FROM tickets WHERE finding_id=?", (d["id"],)).fetchone()
    d["ticket_id"] = t["id"] if t else None
    return d


def set_status(conn, finding_id: int, status: str):
    closed_at = risk.iso(risk.now()) if status == "closed" else None
    conn.execute(
        "UPDATE findings SET status=?, closed_at=? WHERE id=?", (status, closed_at, finding_id)
    )
    tstatus = "closed" if status == "closed" else "open"
    conn.execute("UPDATE tickets SET status=? WHERE finding_id=?", (tstatus, finding_id))
    conn.commit()


# ---------------------------------------------------------- dashboards ----
def summary(conn) -> dict:
    rows = [dict(r) for r in conn.execute("SELECT * FROM findings")]
    by_sev = {s: 0 for s in ("critical", "high", "medium", "low")}
    states = {"met": 0, "breached_closed": 0, "on_track": 0, "at_risk": 0, "breached": 0}
    open_count = 0
    for r in rows:
        states[risk.sla_status(r)] += 1
        if r["status"] != "closed":
            open_count += 1
            by_sev[r["severity"]] += 1
    total = len(rows)
    ok = states["met"] + states["on_track"] + states["at_risk"]
    return {
        "total": total,
        "open": open_count,
        "open_by_severity": by_sev,
        "sla": states,
        "sla_compliance_pct": round(100 * ok / total, 1) if total else 100.0,
    }


def burndown(conn, days: int = 30) -> list:
    rows = [dict(r) for r in conn.execute("SELECT first_seen, closed_at FROM findings")]
    today = risk.now().replace(hour=23, minute=59, second=59)
    out = []
    for i in range(days - 1, -1, -1):
        day = today - timedelta(days=i)
        open_n = sum(
            1
            for r in rows
            if risk.parse_iso(r["first_seen"]) <= day
            and (not r["closed_at"] or risk.parse_iso(r["closed_at"]) > day)
        )
        out.append({"date": day.strftime("%Y-%m-%d"), "open": open_n})
    return out


def heatmap(conn) -> list:
    out = []
    for a in conn.execute("SELECT * FROM assets ORDER BY name"):
        counts = {s: 0 for s in ("critical", "high", "medium", "low")}
        for r in conn.execute(
            "SELECT severity, COUNT(*) c FROM findings WHERE asset_id=? AND status!='closed' "
            "GROUP BY severity",
            (a["id"],),
        ):
            counts[r["severity"]] = r["c"]
        weighted = counts["critical"] * 10 + counts["high"] * 5 + counts["medium"] * 2 + counts["low"]
        out.append({"asset": a["name"], "owner": a["owner"], "counts": counts, "risk": weighted})
    return out
