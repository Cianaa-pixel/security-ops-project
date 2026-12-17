"""Milestone 1: ingest CTI feeds (AlienVault OTX format) into the datastore."""
import json
import os

import httpx

from . import enrich, stix

SAMPLE = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "sample_data", "otx_sample.json"
)

OTX_TYPE_MAP = {
    "IPv4": "ipv4",
    "domain": "domain",
    "hostname": "domain",
    "FileHash-SHA256": "sha256",
    "CVE": "cve",
}


def load_sample_pulses() -> list:
    with open(SAMPLE, encoding="utf-8") as f:
        return json.load(f)["results"]


def fetch_otx(api_key: str, limit: int = 20) -> list:
    """Live pull from AlienVault OTX (needs a free API key)."""
    r = httpx.get(
        "https://otx.alienvault.com/api/v1/pulses/subscribed",
        headers={"X-OTX-API-KEY": api_key},
        params={"limit": limit},
        timeout=30,
    )
    r.raise_for_status()
    return r.json().get("results", [])


def pulses_to_indicators(pulses: list, source: str) -> list:
    """Flatten OTX pulses into our normalized indicator dicts."""
    out = []
    for pulse in pulses:
        actor = pulse.get("adversary") or None
        techniques = [a["id"] for a in pulse.get("attack_ids", [])]
        for ind in pulse.get("indicators", []):
            t = OTX_TYPE_MAP.get(ind.get("type"))
            if not t:
                continue
            out.append(
                {
                    "type": t,
                    "value": ind["indicator"].strip().lower()
                    if t != "cve"
                    else ind["indicator"].strip().upper(),
                    # one "source" per pulse so independent reports of the
                    # same indicator raise its confidence
                    "source": f"{source}/{pulse.get('name', 'pulse')}".replace(",", ";"),
                    "actor": actor,
                    "techniques": techniques,
                }
            )
    return out


def store_indicators(conn, indicators: list) -> dict:
    """Insert new indicators, merge sources for ones we already know."""
    added = updated = 0
    for i in indicators:
        row = conn.execute(
            "SELECT * FROM indicators WHERE type=? AND value=?",
            (i["type"], i["value"]),
        ).fetchone()
        if row:
            sources = set(row["source"].split(",")) | {i["source"]}
            actor = row["actor"] or i.get("actor")
            conf = enrich.score(i["type"], len(sources), bool(actor))
            conn.execute(
                "UPDATE indicators SET source=?, confidence=?, actor=? WHERE id=?",
                (",".join(sorted(sources)), conf, actor, row["id"]),
            )
            updated += 1
        else:
            conf = enrich.score(i["type"], 1, bool(i.get("actor")))
            first_seen = stix.now_iso()
            record = {**i, "confidence": conf, "first_seen": first_seen}
            obj = stix.to_stix(record)
            conn.execute(
                """INSERT INTO indicators
                   (type, value, source, confidence, actor, techniques,
                    stix_id, stix_json, first_seen)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    i["type"],
                    i["value"],
                    i["source"],
                    conf,
                    i.get("actor"),
                    json.dumps(i.get("techniques", [])),
                    obj["id"],
                    json.dumps(obj),
                    first_seen,
                ),
            )
            added += 1
    conn.commit()
    return {"added": added, "updated": updated}
