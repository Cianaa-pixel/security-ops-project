"""VulnTrack API (FastAPI)."""
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from . import connectors, db, demo, risk, service


@asynccontextmanager
async def lifespan(_app):
    db.init_db()
    yield


app = FastAPI(title="VulnTrack", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"]
)

VALID_STATUS = {"open", "in_progress", "closed"}


@app.get("/health")
def health():
    return {"status": "ok"}


# ---------------------------------------------------------------- scans ----
class ScanUpload(BaseModel):
    raw: str  # raw scanner output (JSON text, or CSV text for OpenVAS)


@app.post("/scans/{scanner}")
def upload_scan(scanner: str, body: ScanUpload):
    """Milestones 1+2: parse, normalize, deduplicate, score and ticket."""
    try:
        normalized = connectors.parse(scanner, body.raw)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception as e:  # malformed scanner output
        raise HTTPException(422, f"Could not parse {scanner} output: {e}")
    conn = db.get_conn()
    result = service.ingest(conn, normalized)
    conn.close()
    return result


@app.post("/demo/load")
def load_demo():
    """Load sample assets and scans from every scanner (for the demo)."""
    conn = db.get_conn()
    result = demo.load(conn)
    conn.close()
    return result


# --------------------------------------------------------------- assets ----
class AssetIn(BaseModel):
    name: str
    criticality: int = 3
    internet_exposed: bool = False
    owner: str = "unassigned"


@app.get("/assets")
def list_assets():
    conn = db.get_conn()
    rows = [dict(r) for r in conn.execute("SELECT * FROM assets ORDER BY name")]
    conn.close()
    return rows


@app.post("/assets")
def save_asset(a: AssetIn):
    if not 1 <= a.criticality <= 5:
        raise HTTPException(400, "criticality must be 1-5")
    conn = db.get_conn()
    service.upsert_asset(conn, a.name, a.criticality, a.internet_exposed, a.owner)
    n = service.rescore_all(conn)  # asset context changed -> risk changes
    conn.close()
    return {"ok": True, "findings_rescored": n}


# ------------------------------------------------------------- findings ----
@app.get("/findings")
def list_findings(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = Query(200, le=1000),
):
    q, args = "SELECT * FROM findings WHERE 1=1", []
    if status:
        q += " AND status=?"
        args.append(status)
    if severity:
        q += " AND severity=?"
        args.append(severity)
    q += " ORDER BY risk DESC LIMIT ?"
    args.append(limit)
    conn = db.get_conn()
    out = [service.finding_out(conn, r) for r in conn.execute(q, args).fetchall()]
    conn.close()
    return out


class FindingUpdate(BaseModel):
    status: str


@app.patch("/findings/{finding_id}")
def update_finding(finding_id: int, body: FindingUpdate):
    if body.status not in VALID_STATUS:
        raise HTTPException(400, f"status must be one of {sorted(VALID_STATUS)}")
    conn = db.get_conn()
    if not conn.execute("SELECT 1 FROM findings WHERE id=?", (finding_id,)).fetchone():
        conn.close()
        raise HTTPException(404, "Finding not found")
    service.set_status(conn, finding_id, body.status)
    row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    out = service.finding_out(conn, row)
    conn.close()
    return out


# -------------------------------------------------------------- tickets ----
@app.get("/tickets")
def list_tickets():
    conn = db.get_conn()
    rows = [
        dict(r) for r in conn.execute("SELECT * FROM tickets ORDER BY id DESC").fetchall()
    ]
    conn.close()
    return rows


# ------------------------------------------------------------------ SLA ----
@app.get("/sla/escalations")
def escalations():
    """Milestone 5: open findings that are about to breach, or already have."""
    conn = db.get_conn()
    out = []
    for r in conn.execute("SELECT * FROM findings WHERE status!='closed' ORDER BY risk DESC"):
        f = service.finding_out(conn, r)
        if f["sla_status"] == "breached":
            f["escalation"] = f"ESCALATE to management: overdue, owner {f['owner']}"
            out.append(f)
        elif f["sla_status"] == "at_risk":
            f["escalation"] = f"WARN owner {f['owner']}: SLA due {f['sla_due']}"
            out.append(f)
    conn.close()
    return out


# ------------------------------------------------------------ dashboard ----
@app.get("/dashboard/summary")
def dashboard_summary():
    conn = db.get_conn()
    out = service.summary(conn)
    out["sla_days"] = risk.SLA_DAYS
    conn.close()
    return out


@app.get("/dashboard/burndown")
def dashboard_burndown(days: int = Query(30, ge=1, le=180)):
    conn = db.get_conn()
    out = service.burndown(conn, days)
    conn.close()
    return out


@app.get("/dashboard/heatmap")
def dashboard_heatmap():
    conn = db.get_conn()
    out = service.heatmap(conn)
    conn.close()
    return out
