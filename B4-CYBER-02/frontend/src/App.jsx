import React, { useCallback, useEffect, useState } from "react";

const API = "/api";

async function call(path, options) {
  const res = await fetch(API + path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || res.statusText);
  }
  return res.json();
}

const SEV_COLOR = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#3b82f6" };
const SLA_LABEL = {
  met: "Met", breached_closed: "Closed late", on_track: "On track", at_risk: "At risk", breached: "Breached",
};

// Semi-circle gauge for SLA compliance %
function Gauge({ value }) {
  const r = 70, cx = 90, cy = 90;
  const angle = Math.PI * (value / 100);
  const ex = cx - r * Math.cos(angle);
  const ey = cy - r * Math.sin(angle);
  const color = value >= 90 ? "#22c55e" : value >= 70 ? "#eab308" : "#ef4444";
  return (
    <svg viewBox="0 0 180 110" style={{ width: "100%", maxWidth: 260 }}>
      <path d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`} fill="none" stroke="#263240" strokeWidth="14" />
      <path d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${ex} ${ey}`} fill="none" stroke={color} strokeWidth="14" strokeLinecap="round" />
      <text x={cx} y={cy - 8} textAnchor="middle" fill="#e6edf3" fontSize="26" fontWeight="700">{value}%</text>
      <text x={cx} y={cy + 12} textAnchor="middle" fill="#8b9bab" fontSize="10">SLA compliance</text>
    </svg>
  );
}

// Line chart of open findings per day
function Burndown({ data }) {
  const W = 520, H = 200, P = 28;
  if (!data.length) return null;
  const max = Math.max(1, ...data.map((d) => d.open));
  const x = (i) => P + (i / Math.max(1, data.length - 1)) * (W - 2 * P);
  const y = (v) => H - P - (v / max) * (H - 2 * P);
  const pts = data.map((d, i) => `${x(i)},${y(d.open)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: "100%" }}>
      {[0, 0.5, 1].map((t) => (
        <g key={t}>
          <line x1={P} x2={W - P} y1={y(max * t)} y2={y(max * t)} stroke="#263240" />
          <text x="2" y={y(max * t) + 4} fill="#8b9bab" fontSize="10">{Math.round(max * t)}</text>
        </g>
      ))}
      <polyline points={pts} fill="none" stroke="#22d3ee" strokeWidth="2.5" />
      <text x={P} y={H - 6} fill="#8b9bab" fontSize="10">{data[0].date}</text>
      <text x={W - P} y={H - 6} fill="#8b9bab" fontSize="10" textAnchor="end">{data[data.length - 1].date}</text>
    </svg>
  );
}

// Asset x severity heat map
function Heatmap({ rows }) {
  const maxRisk = Math.max(1, ...rows.map((r) => r.risk));
  return (
    <table>
      <thead><tr><th>Asset</th><th>Owner</th>{Object.keys(SEV_COLOR).map((s) => <th key={s}>{s}</th>)}<th>Risk</th></tr></thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.asset}>
            <td>{r.asset}</td>
            <td className="muted">{r.owner}</td>
            {Object.keys(SEV_COLOR).map((s) => (
              <td key={s} style={{ background: r.counts[s] ? SEV_COLOR[s] + "55" : "transparent", textAlign: "center" }}>
                {r.counts[s] || ""}
              </td>
            ))}
            <td style={{ background: `rgba(239,68,68,${(r.risk / maxRisk) * 0.8})`, textAlign: "center" }}>{r.risk}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function App() {
  const [summary, setSummary] = useState(null);
  const [burndown, setBurndown] = useState([]);
  const [heatmap, setHeatmap] = useState([]);
  const [findings, setFindings] = useState([]);
  const [escalations, setEscalations] = useState([]);
  const [tickets, setTickets] = useState([]);
  const [msg, setMsg] = useState("");

  const refresh = useCallback(async () => {
    try {
      setSummary(await call("/dashboard/summary"));
      setBurndown(await call("/dashboard/burndown?days=30"));
      setHeatmap(await call("/dashboard/heatmap"));
      setFindings(await call("/findings?limit=100"));
      setEscalations(await call("/sla/escalations"));
      setTickets(await call("/tickets"));
    } catch (e) {
      setMsg("Backend not reachable: " + e.message);
    }
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  const loadDemo = async () => {
    const r = await call("/demo/load", { method: "POST" });
    setMsg(`Loaded: ${r.received} raw findings, ${r.new_findings} unique, ${r.duplicates_merged} duplicates merged, ${r.tickets_opened} tickets opened`);
    refresh();
  };

  const setStatus = async (id, status) => {
    await call(`/findings/${id}`, { method: "PATCH", body: JSON.stringify({ status }) });
    refresh();
  };

  return (
    <>
      <header>
        <h1>Vuln<span>Track</span> <span className="muted" style={{ fontSize: 13 }}>vulnerability management portal</span></h1>
        <button onClick={loadDemo}>Load demo scans</button>
      </header>
      {msg && <div className="muted" style={{ padding: "8px 24px" }}>{msg}</div>}

      <main>
        <div className="card span-3">
          <h2>SLA compliance</h2>
          <Gauge value={summary?.sla_compliance_pct ?? 100} />
        </div>
        <div className="card span-3">
          <h2>Open findings</h2>
          <div className="big">{summary?.open ?? "–"}</div>
          {Object.entries(summary?.open_by_severity || {}).map(([s, n]) => (
            <div key={s}><span className={`badge ${s}`}>{s}</span> {n}</div>
          ))}
        </div>
        <div className="card span-6">
          <h2>Burn-down: open findings, last 30 days</h2>
          <Burndown data={burndown} />
        </div>

        <div className="card span-6">
          <h2>Asset risk heat map</h2>
          <Heatmap rows={heatmap} />
        </div>
        <div className="card span-6">
          <h2>SLA escalations ({escalations.length})</h2>
          {escalations.map((e) => (
            <div key={e.id} style={{ marginBottom: 6 }}>
              <span className={`badge ${e.severity}`}>{e.severity}</span> {e.title} on <b>{e.asset}</b>
              <div className="muted">{e.escalation}</div>
            </div>
          ))}
          {!escalations.length && <span className="muted">Nothing at risk right now.</span>}
        </div>

        <div className="card span-12">
          <h2>Prioritised findings (highest risk first)</h2>
          <table>
            <thead><tr><th>Risk</th><th>Sev</th><th>Asset</th><th>Finding</th><th>CVE</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Scanners</th><th>SLA</th><th>Status</th><th></th></tr></thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id} style={{ opacity: f.status === "closed" ? 0.5 : 1 }}>
                  <td><b>{f.risk}</b></td>
                  <td><span className={`badge ${f.severity}`}>{f.severity}</span></td>
                  <td>{f.asset}</td>
                  <td>{f.title}</td>
                  <td>{f.cve || "–"}</td>
                  <td>{f.cvss}</td>
                  <td>{f.epss.toFixed(2)}</td>
                  <td>{f.kev ? "yes" : ""}</td>
                  <td>{f.scanners.map((s) => <span className="tag" key={s}>{s}</span>)}</td>
                  <td>{SLA_LABEL[f.sla_status]}</td>
                  <td>{f.status}</td>
                  <td>
                    {f.status !== "closed" && (
                      <>
                        {f.status === "open" && <button className="ghost" onClick={() => setStatus(f.id, "in_progress")}>Start</button>}
                        <button onClick={() => setStatus(f.id, "closed")}>Close</button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
              {!findings.length && <tr><td colSpan="12" className="muted">No findings yet – click “Load demo scans”.</td></tr>}
            </tbody>
          </table>
        </div>

        <div className="card span-12">
          <h2>Remediation tickets</h2>
          <table>
            <thead><tr><th>#</th><th>Title</th><th>Assignee</th><th>Status</th></tr></thead>
            <tbody>
              {tickets.map((t) => (
                <tr key={t.id} title={t.body}>
                  <td>{t.id}</td><td>{t.title}</td><td>{t.assignee}</td><td>{t.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </main>
    </>
  );
}
