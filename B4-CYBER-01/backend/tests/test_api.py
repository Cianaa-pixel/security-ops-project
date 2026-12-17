import os
import sys
import tempfile

# Use a throwaway DB and make `app` importable when running `pytest` from backend/
os.environ["THREATLENS_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

from app import enrich, feeds, stix  # noqa: E402
from app.main import app  # noqa: E402


def test_confidence_scoring():
    assert enrich.score("ipv4", 1, False) == 60
    assert enrich.score("ipv4", 2, True) == 80
    assert enrich.score("sha256", 5, True) == 100  # capped


def test_stix_pattern_and_deterministic_id():
    ind = {"type": "ipv4", "value": "1.2.3.4", "confidence": 60}
    a, b = stix.to_stix(ind), stix.to_stix(ind)
    assert a["id"] == b["id"]
    assert a["pattern"] == "[ipv4-addr:value = '1.2.3.4']"
    assert stix.to_stix({"type": "cve", "value": "CVE-2021-44228"})["type"] == "vulnerability"


def test_otx_flattening():
    inds = feeds.pulses_to_indicators(feeds.load_sample_pulses(), "t")
    kinds = {i["type"] for i in inds}
    assert kinds == {"ipv4", "domain", "sha256", "cve"}


def test_full_workflow():
    with TestClient(app) as c:
        assert c.get("/health").json() == {"status": "ok"}

        r = c.post("/feeds/ingest?source=sample").json()
        assert r["added"] > 0
        # re-ingesting must not create duplicates
        r2 = c.post("/feeds/ingest?source=sample").json()
        assert r2["added"] == 0

        # 185.220.101.5 is reported by two pulses -> higher confidence
        inds = {i["value"]: i for i in c.get("/indicators").json()}
        assert inds["185.220.101.5"]["confidence"] > inds["91.219.236.18"]["confidence"]

        res = c.post("/logs/ingest-sample").json()
        assert res["alerts_created"] >= 5
        # running again creates nothing new (dedup)
        assert c.post("/logs/ingest-sample").json()["alerts_created"] == 0

        alerts = c.get("/alerts").json()
        a = alerts[0]
        assert a["techniques"] and "name" in a["techniques"][0]

        # triage workflow
        aid = a["id"]
        r = c.patch(f"/alerts/{aid}", json={"status": "investigating", "assignee": "priya"})
        assert r.json()["assignee"] == "priya"
        assert c.patch(f"/alerts/{aid}", json={"status": "closed"}).status_code == 400
        r = c.patch(f"/alerts/{aid}", json={"status": "closed", "resolution": "False positive"})
        assert r.json()["status"] == "closed"
        assert c.patch(f"/alerts/{aid}", json={"status": "bogus"}).status_code == 400

        c.post(f"/alerts/{aid}/notes", json={"author": "priya", "body": "checked proxy logs"})
        assert len(c.get(f"/alerts/{aid}").json()["notes"]) == 1

        # blocklist + taxii + stats
        assert "185.220.101.5" in c.get("/blocklist").text
        bundle = c.get("/taxii2/threatlens/collections/indicators/objects/").json()
        assert bundle["type"] == "bundle" and len(bundle["objects"]) > 0
        stats = c.get("/dashboard/stats").json()
        assert stats["indicators_total"] > 0 and stats["alerts_total"] > 0
        assert any(a["name"] == "APT28" for a in stats["actor_map"])


def test_bots_converter_and_custom_feed():
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "scripts"))
    import convert_bots_export as cb

    path = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                        "sample_data", "bots_export_example.csv")
    with open(path, encoding="utf-8") as f:
        converted, report = cb.convert(f.read())
    assert report["rows_converted"] == 4 and report["rows_skipped"] == 1
    assert report["columns_used"]["dest_domain"] == "site"
    lines = converted.strip().splitlines()
    assert lines[0] == "timestamp,src_ip,dest_ip,dest_domain,action,bytes"
    assert "www.google.com," in converted           # port stripped from host
    assert ",45.9.148.108,,allow" in converted      # bare IP moved to dest_ip

    with TestClient(app) as c:
        r = c.post("/feeds/custom", json=[
            {"type": "domain", "value": "Evil-Test.EXAMPLE", "actor": "FIN7", "techniques": ["T1204"]},
        ])
        assert r.json()["added"] == 1
        assert c.post("/feeds/custom", json=[{"type": "bogus", "value": "x"}]).status_code == 400
        c.post("/feeds/ingest?source=sample")
        res = c.post("/logs/ingest", json={"csv": converted}).json()
        assert res["events_processed"] == 4
        values = {a["indicator_value"] for a in c.get("/alerts").json()}
        assert "login-secure-update.com" in values and "cdn-invoice-portal.org" in values
