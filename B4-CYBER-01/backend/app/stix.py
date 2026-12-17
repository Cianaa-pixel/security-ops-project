"""Convert normalized indicators into STIX 2.1 objects and bundles."""
import uuid
from datetime import datetime, timezone

# Fixed namespace so the same indicator always gets the same STIX id.
NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")

PATTERNS = {
    "ipv4": "[ipv4-addr:value = '{v}']",
    "domain": "[domain-name:value = '{v}']",
    "sha256": "[file:hashes.'SHA-256' = '{v}']",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def to_stix(ind: dict) -> dict:
    """Return a STIX 2.1 Indicator (or Vulnerability for CVEs)."""
    ts = ind.get("first_seen") or now_iso()
    sid_seed = f"{ind['type']}:{ind['value']}"
    if ind["type"] == "cve":
        return {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": f"vulnerability--{uuid.uuid5(NAMESPACE, sid_seed)}",
            "created": ts,
            "modified": ts,
            "name": ind["value"],
            "external_references": [
                {"source_name": "cve", "external_id": ind["value"]}
            ],
        }
    obj = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid5(NAMESPACE, sid_seed)}",
        "created": ts,
        "modified": ts,
        "name": f"{ind['type']} {ind['value']}",
        "pattern": PATTERNS[ind["type"]].format(v=ind["value"]),
        "pattern_type": "stix",
        "valid_from": ts,
        "confidence": ind.get("confidence", 50),
        "indicator_types": ["malicious-activity"],
    }
    if ind.get("actor"):
        obj["labels"] = [ind["actor"]]
    return obj


def bundle(objects: list) -> dict:
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
