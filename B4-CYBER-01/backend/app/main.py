"""ThreatLens API (FastAPI)."""
import json
import os
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel

from . import correlate, db, enrich, feeds, stix

@asynccontextmanager
async def lifespan(_app):
    db.init_db()
    yield


app = FastAPI(title="ThreatLens", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"]
)

VALID_STATUS = {"new", "investigating", "closed"}


@app.get("/health")
def health():
    return {"status": "ok"}


# ---------------------------------------------------------------- feeds ----
@app.post("/feeds/ingest")
def ingest_feed(source: str = Query("sample", pattern="^(sample|otx)$")):
    """Milestone 1: pull indicators from OTX (live) or the bundled sample."""
    if source == "otx":
        key = os.environ.get("OTX_API_KEY")
        if not key:
            raise HTTPException(400, "Set OTX_API_KEY to use the live OTX feed")
        pulses = feeds.fetch_otx(key)
    else:
        pulses = feeds.load_sample_pulses()
    inds = feeds.pulses_to_indicators(pulses, source=f"otx-{source}")
    conn = db.get_conn()
    result = feeds.store_indicators(conn, inds)
    conn.close()
    return {"pulses": len(pulses), **result}


class CustomIndicator(BaseModel):
    type: str  # ipv4 | domain | sha256 | cve
    value: str
    actor: Optional[str] = None
    techniques: list = []
    source: str = "custom"


@app.post("/feeds/custom")
def ingest_custom(items: list[CustomIndicator]):
    """Add indicators from any other source (e.g. IoCs found while analysing a
    BOTS v2 export, a MISP export, or a public report)."""
    allowed = {"ipv4", "domain", "sha256", "cve"}
    inds = []
    for i in items:
        if i.type not in allowed:
            raise HTTPException(400, f"type must be one of {sorted(allowed)}")
        value = i.value.strip()
        inds.append(
            {
                "type": i.type,
                "value": value.upper() if i.type == "cve" else value.lower(),
                "source": f"custom/{i.source}".replace(",", ";"),
                "actor": i.actor,
                "techniques": i.techniques,
            }
        )
    conn = db.get_conn()
    result = feeds.store_indicators(conn, inds)
    conn.close()
    return result


def _ind_out(row) -> dict:
    d = dict(row)
    d.pop("stix_json", None)
    d["techniques"] = json.loads(d["techniques"] or "[]")
    return d


@app.get("/indicators")
def list_indicators(type: Optional[str] = None, limit: int = 200):
    conn = db.get_conn()
    if type:
        rows = conn.execute(
            "SELECT * FROM indicators WHERE type=? ORDER BY confidence DESC LIMIT ?",
            (type, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM indicators ORDER BY confidence DESC LIMIT ?", (limit,)
        ).fetchall()
    conn.close()
    return [_ind_out(r) for r in rows]


# ----------------------------------------------------------- STIX / TAXII ---
TAXII_MEDIA = "application/taxii+json;version=2.1"


@app.get("/taxii2/")
def taxii_discovery():
    return JSONResponse(
        {
            "title": "ThreatLens TAXII server",
            "default": "/taxii2/threatlens/",
            "api_roots": ["/taxii2/threatlens/"],
        },
        media_type=TAXII_MEDIA,
    )


@app.get("/taxii2/threatlens/collections/")
def taxii_collections():
    return JSONResponse(
        {
            "collections": [
                {
                    "id": "indicators",
                    "title": "ThreatLens IoCs",
                    "can_read": True,
                    "can_write": False,
                    "media_types": ["application/stix+json;version=2.1"],
                }
            ]
        },
        media_type=TAXII_MEDIA,
    )


@app.get("/taxii2/threatlens/collections/indicators/objects/")
def taxii_objects():
    conn = db.get_conn()
    rows = conn.execute("SELECT stix_json FROM indicators").fetchall()
    conn.close()
    objects = [json.loads(r["stix_json"]) for r in rows]
    return JSONResponse(stix.bundle(objects), media_type="application/stix+json;version=2.1")


@app.get("/stix/bundle")
def stix_bundle():
    """Convenience alias of the TAXII objects endpoint."""
    return taxii_objects()


# ----------------------------------------------------------------- logs ----
class LogUpload(BaseModel):
    csv: str


@app.post("/logs/ingest")
def ingest_logs(body: LogUpload):
    """Milestone 3: correlate CSV firewall/proxy logs with stored indicators."""
    events = correlate.parse_logs(body.csv)
    conn = db.get_conn()
    result = correlate.correlate(conn, events)
    conn.close()
    return result


@app.post("/logs/ingest-sample")
def ingest_sample_logs():
    path = os.path.join(
        os.path.dirname(os.path.dirname(__file__)), "sample_data", "firewall_sample.csv"
    )
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return ingest_logs(LogUpload(csv=text))


# --------------------------------------------------------------- alerts ----
@app.get("/alerts")
def list_alerts(status: Optional[str] = None, assignee: Optional[str] = None):
    q, args = "SELECT * FROM alerts WHERE 1=1", []
    if status:
        q += " AND status=?"
        args.append(status)
    if assignee:
        q += " AND assignee=?"
        args.append(assignee)
    q += " ORDER BY confidence DESC, id DESC"
    conn = db.get_conn()
    rows = conn.execute(q, args).fetchall()
    conn.close()
    return [correlate.alert_out(r) for r in rows]


@app.get("/alerts/{alert_id}")
def get_alert(alert_id: int):
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Alert not found")
    notes = [
        dict(n)
        for n in conn.execute(
            "SELECT * FROM notes WHERE alert_id=? ORDER BY id", (alert_id,)
        ).fetchall()
    ]
    conn.close()
    out = correlate.alert_out(row)
    out["notes"] = notes
    return out


class AlertUpdate(BaseModel):
    status: Optional[str] = None
    assignee: Optional[str] = None
    resolution: Optional[str] = None


@app.patch("/alerts/{alert_id}")
def update_alert(alert_id: int, body: AlertUpdate):
    """Milestone 5: assign, investigate and close alerts."""
    if body.status and body.status not in VALID_STATUS:
        raise HTTPException(400, f"status must be one of {sorted(VALID_STATUS)}")
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Alert not found")
    if body.status == "closed" and not (body.resolution or row["resolution"]):
        conn.close()
        raise HTTPException(400, "A resolution is required to close an alert")
    status = body.status or row["status"]
    assignee = body.assignee if body.assignee is not None else row["assignee"]
    resolution = body.resolution if body.resolution is not None else row["resolution"]
    closed_at = stix.now_iso() if status == "closed" else None
    conn.execute(
        "UPDATE alerts SET status=?, assignee=?, resolution=?, closed_at=? WHERE id=?",
        (status, assignee, resolution, closed_at, alert_id),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    conn.close()
    return correlate.alert_out(row)


class NoteIn(BaseModel):
    author: str
    body: str


@app.post("/alerts/{alert_id}/notes")
def add_note(alert_id: int, note: NoteIn):
    conn = db.get_conn()
    if not conn.execute("SELECT 1 FROM alerts WHERE id=?", (alert_id,)).fetchone():
        conn.close()
        raise HTTPException(404, "Alert not found")
    conn.execute(
        "INSERT INTO notes (alert_id, author, body, created_at) VALUES (?,?,?,?)",
        (alert_id, note.author, note.body, stix.now_iso()),
    )
    conn.commit()
    conn.close()
    return {"ok": True}


# ------------------------------------------------------------ dashboard ----
@app.get("/blocklist", response_class=PlainTextResponse)
def blocklist(min_confidence: int = 70, type: str = "ipv4"):
    """Milestone 6: plain-text blocklist a firewall can poll."""
    conn = db.get_conn()
    rows = conn.execute(
        "SELECT value FROM indicators WHERE type=? AND confidence>=? ORDER BY value",
        (type, min_confidence),
    ).fetchall()
    conn.close()
    return "\n".join(r["value"] for r in rows) + "\n"


@app.get("/dashboard/stats")
def dashboard_stats():
    conn = db.get_conn()

    def group(sql):
        return {r[0]: r[1] for r in conn.execute(sql).fetchall()}

    by_type = group("SELECT type, COUNT(*) FROM indicators GROUP BY type")
    by_status = group("SELECT status, COUNT(*) FROM alerts GROUP BY status")
    by_sev = group("SELECT severity, COUNT(*) FROM alerts GROUP BY severity")
    actor_alerts = group(
        "SELECT actor, COUNT(*) FROM alerts WHERE actor IS NOT NULL GROUP BY actor"
    )
    actor_inds = group(
        "SELECT actor, COUNT(*) FROM indicators WHERE actor IS NOT NULL GROUP BY actor"
    )
    recent = [
        correlate.alert_out(r)
        for r in conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 8").fetchall()
    ]
    conn.close()

    actor_map = []
    for name, n_ind in actor_inds.items():
        prof = enrich.actor_profile(name) or {}
        actor_map.append(
            {
                "name": name,
                "country": prof.get("country"),
                "lat": prof.get("lat"),
                "lon": prof.get("lon"),
                "indicators": n_ind,
                "alerts": actor_alerts.get(name, 0),
            }
        )
    return {
        "indicators_by_type": by_type,
        "indicators_total": sum(by_type.values()),
        "alerts_by_status": by_status,
        "alerts_by_severity": by_sev,
        "alerts_total": sum(by_status.values()),
        "actor_map": actor_map,
        "recent_alerts": recent,
    }
