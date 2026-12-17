import os
import sys
import tempfile
from datetime import timedelta

os.environ["VULNTRACK_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

from app import connectors, risk  # noqa: E402
from app.main import app  # noqa: E402

DATA = os.path.join(os.path.dirname(os.path.dirname(__file__)), "sample_data")


def read(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        return f.read()


def test_risk_score_weights():
    low = risk.risk_score(5.0, 0.01, False, 1, False)
    high = risk.risk_score(10.0, 0.97, True, 5, True)
    assert high > low
    assert high == 99.2  # 40 + 24.25 + 20 + 10 + 5 = 99.25 (rounded to 1 dp)
    # KEV alone moves a finding up the queue
    assert risk.risk_score(7.0, 0.1, True, 3, False) > risk.risk_score(7.0, 0.1, False, 3, False)


def test_severity_and_sla_days():
    assert risk.severity_from_risk(80) == "critical"
    assert risk.severity_from_risk(40) == "medium"
    assert risk.SLA_DAYS["critical"] == 7 and risk.SLA_DAYS["high"] == 30


def test_sla_status_transitions():
    now = risk.now()
    base = {"status": "open", "closed_at": None}
    first = risk.iso(now - timedelta(days=1))
    ok = {**base, "first_seen": first, "sla_due": risk.iso(now + timedelta(days=20))}
    risky = {**base, "first_seen": first, "sla_due": risk.iso(now + timedelta(days=1))}
    late = {**base, "first_seen": first, "sla_due": risk.iso(now - timedelta(hours=1))}
    assert risk.sla_status(ok) == "on_track"
    assert risk.sla_status(risky) == "at_risk"
    assert risk.sla_status(late) == "breached"


def test_connectors_normalize():
    t = connectors.parse("trivy", read("trivy_sample.json"))
    o = connectors.parse("openvas", read("openvas_sample.csv"))
    z = connectors.parse("zap", read("zap_sample.json"))
    s = connectors.parse("semgrep", read("semgrep_sample.json"))
    assert t[0]["cve"] == "CVE-2021-44228" and t[0]["cvss"] == 10.0
    assert any(f["cve"] is None for f in o)  # OpenVAS rows without a CVE
    assert z[0]["scanner"] == "zap" and s[0]["scanner"] == "semgrep"


def test_dedup_across_scanners_and_workflow():
    with TestClient(app) as c:
        assert c.get("/health").json() == {"status": "ok"}

        c.post("/assets", json={"name": "web-01", "criticality": 5,
                                "internet_exposed": True, "owner": "alice@corp.example"})
        r1 = c.post("/scans/trivy", json={"raw": read("trivy_sample.json")}).json()
        r2 = c.post("/scans/openvas", json={"raw": read("openvas_sample.csv")}).json()
        assert r1["new_findings"] == 4
        # Log4Shell on web-01 was already reported by Trivy -> merged, not duplicated
        assert r2["duplicates_merged"] >= 1

        findings = c.get("/findings").json()
        log4j = [f for f in findings if f["cve"] == "CVE-2021-44228"]
        assert len(log4j) == 1
        assert set(log4j[0]["scanners"]) == {"trivy", "openvas"}
        assert log4j[0]["kev"] is True and log4j[0]["severity"] == "critical"

        # sorted by risk, highest first
        risks = [f["risk"] for f in findings]
        assert risks == sorted(risks, reverse=True)

        # a ticket was opened for the owner
        tickets = c.get("/tickets").json()
        assert tickets and tickets[0]["assignee"]

        # closing the finding closes its ticket and meets the SLA
        fid = log4j[0]["id"]
        out = c.patch(f"/findings/{fid}", json={"status": "closed"}).json()
        assert out["sla_status"] == "met"
        assert any(t["status"] == "closed" for t in c.get("/tickets").json())
        assert c.patch(f"/findings/{fid}", json={"status": "nope"}).status_code == 400
        assert c.post("/scans/unknown", json={"raw": "x"}).status_code == 400


def test_demo_dashboards():
    with TestClient(app) as c:
        assert c.post("/demo/load").json()["received"] > 0
        s = c.get("/dashboard/summary").json()
        assert s["total"] > 0 and 0 <= s["sla_compliance_pct"] <= 100
        bd = c.get("/dashboard/burndown?days=30").json()
        assert len(bd) == 30
        hm = c.get("/dashboard/heatmap").json()
        assert any(a["asset"] == "web-01" for a in hm)
        esc = c.get("/sla/escalations").json()
        assert all("escalation" in e for e in esc)


def test_nvd_importer_and_cvss_fallback(tmp_path):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "scripts"))
    import json as _json
    import import_nvd

    table = import_nvd.parse(_json.loads(read("nvd_api2_excerpt.json")))
    assert table["CVE-2021-44228"]["cvss"] == 10.0
    assert table["CVE-2017-0144"]["severity"] == "HIGH"

    legacy = {"CVE_Items": [{"cve": {"CVE_data_meta": {"ID": "CVE-1999-0001"},
                                      "description": {"description_data": [{"lang": "en", "value": "x"}]}},
                              "impact": {"baseMetricV3": {"cvssV3": {"baseScore": 7.5, "baseSeverity": "HIGH"}}}}]}
    assert import_nvd.parse(legacy)["CVE-1999-0001"]["cvss"] == 7.5

    # a finding with scanner CVSS 0 picks up the NVD score
    risk._nvd = {"CVE-2024-9999": {"cvss": 9.0}}
    try:
        assert risk.nvd_cvss("CVE-2024-9999") == 9.0
        assert risk.nvd_cvss("CVE-0000-0000") is None
        with TestClient(app) as c:
            raw = ("IP,Hostname,Port,NVT Name,CVEs,CVSS,Severity\n"
                   "10.9.9.9,nvd-host-01,80,Test flaw,CVE-2024-9999,0,Unknown\n")
            assert c.post("/scans/openvas", json={"raw": raw}).status_code == 200
            f = [x for x in c.get("/findings").json() if x["cve"] == "CVE-2024-9999"][0]
            assert f["cvss"] == 9.0
    finally:
        risk._nvd = None
