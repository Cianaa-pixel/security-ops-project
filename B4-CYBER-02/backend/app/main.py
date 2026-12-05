import json

from fastapi import Depends, FastAPI, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import Base, engine, get_db
from app.models import Finding, now
from app.parser import parse_trivy

Base.metadata.create_all(engine)
ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

app = FastAPI(title="VulnTrack")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"])


@app.post("/upload/trivy")
async def upload_trivy(file: UploadFile, db: Session = Depends(get_db)):
    report = json.loads(await file.read())
    new = duplicates = 0
    for f in parse_trivy(report):
        existing = db.scalars(
            select(Finding).where(
                Finding.asset == f["asset"],
                Finding.cve == f["cve"],
                Finding.package == f["package"],
            )
        ).first()
        if existing:
            existing.seen_count += 1
            existing.last_seen = now()
            duplicates += 1
        else:
            db.add(Finding(scanner="trivy", **f))
            new += 1
    db.commit()
    return {"new": new, "duplicates": duplicates}


@app.get("/findings")
def list_findings(db: Session = Depends(get_db)):
    rows = db.scalars(select(Finding)).all()
    rows.sort(key=lambda r: ORDER.get(r.severity, 4))
    return [
        {c.name: getattr(r, c.name) for c in Finding.__table__.columns} for r in rows
    ]