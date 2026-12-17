"""Enrichment: threat actor profiles, MITRE ATT&CK names, confidence scoring."""
import json
import os

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "sample_data")

_actors = None
_attack = None


def _load(name):
    with open(os.path.join(DATA_DIR, name), encoding="utf-8") as f:
        return json.load(f)


def actors() -> dict:
    global _actors
    if _actors is None:
        _actors = _load("actors.json")
    return _actors


def attack() -> dict:
    global _attack
    if _attack is None:
        _attack = _load("attack.json")
    return _attack


def actor_profile(name):
    if not name:
        return None
    return actors().get(name)


def technique_details(ids):
    table = attack()
    return [{"id": t, "name": table.get(t, "Unknown technique")} for t in ids]


BASE = {"ipv4": 60, "domain": 55, "sha256": 70, "cve": 50}


def score(ind_type: str, source_count: int, has_actor: bool) -> int:
    """Confidence 0-100.

    base by indicator type
    + 10 for every extra source that reports it (max +20)
    + 10 if it is attributed to a known actor
    """
    value = BASE.get(ind_type, 50)
    value += min(20, 10 * max(0, source_count - 1))
    if has_actor:
        value += 10
    return min(100, value)


def severity(confidence: int) -> str:
    if confidence >= 90:
        return "critical"
    if confidence >= 75:
        return "high"
    if confidence >= 55:
        return "medium"
    return "low"
