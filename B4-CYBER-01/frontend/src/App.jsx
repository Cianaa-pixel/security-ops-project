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
  const type = res.headers.get("content-type") || "";
  return type.includes("json") ? res.json() : res.text();
}

// --- threat actor map: simple equirectangular projection on an SVG ---
function ActorMap({ actors }) {
  const W = 600, H = 300;
  const x = (lon) => ((lon + 180) / 360) * W;
  const y = (lat) => ((90 - lat) / 180) * H;
  return (
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: "100%", background: "#0b1016", borderRadius: 6 }}>
      {[-60, -30, 0, 30, 60].map((lat) => (
        <line key={lat} x1="0" x2={W} y1={y(lat)} y2={y(lat)} stroke="#1c2733" />
      ))}
      {[-120, -60, 0, 60, 120].map((lon) => (
        <line key={lon} y1="0" y2={H} x1={x(lon)} x2={x(lon)} stroke="#1c2733" />
      ))}
      {actors
        .filter((a) => a.lat != null)
        .map((a) => (
          <g key={a.name}>
            <circle cx={x(a.lon)} cy={y(a.lat)} r={6 + a.indicators * 2} fill="#ef4444" opacity=".35" />
            <circle cx={x(a.lon)} cy={y(a.lat)} r="4" fill="#ef4444" />
            <text x={x(a.lon) + 9} y={y(a.lat) + 4} fill="#e6edf3" fontSize="11">
              {a.name} ({a.indicators})
            </text>
          </g>
        ))}
    </svg>
  );
}

function Stat({ label, value }) {
  return (
    <div className="card span-3">
      <h2>{label}</h2>
      <div className="big">{value ?? "–"}</div>
    </div>
  );
}

export default function App() {
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [selected, setSelected] = useState(null);
  const [blocklist, setBlocklist] = useState("");
  const [msg, setMsg] = useState("");
  const [analyst, setAnalyst] = useState("analyst1");
  const [noteText, setNoteText] = useState("");
  const [filter, setFilter] = useState("");

  const refresh = useCallback(async () => {
    try {
      setStats(await call("/dashboard/stats"));
      setAlerts(await call("/alerts" + (filter ? `?status=${filter}` : "")));
      setBlocklist(await call("/blocklist"));
    } catch (e) {
      setMsg("Backend not reachable: " + e.message);
    }
  }, [filter]);

  // "real-time" telemetry: poll the API every 5 seconds
  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  }, [refresh]);

  const run = async (label, fn) => {
    try {
      const r = await fn();
      setMsg(`${label}: ${typeof r === "string" ? r : JSON.stringify(r)}`);
      refresh();
    } catch (e) {
      setMsg(`${label} failed: ${e.message}`);
    }
  };

  const openAlert = async (id) => setSelected(await call(`/alerts/${id}`));

  const update = async (id, body) => {
    try {
      await call(`/alerts/${id}`, { method: "PATCH", body: JSON.stringify(body) });
      await openAlert(id);
      refresh();
    } catch (e) {
      setMsg(e.message);
    }
  };

  const addNote = async () => {
    if (!noteText.trim()) return;
    await call(`/alerts/${selected.id}/notes`, {
      method: "POST",
      body: JSON.stringify({ author: analyst, body: noteText }),
    });
    setNoteText("");
    openAlert(selected.id);
  };

  const closeAlert = () => {
    const resolution = window.prompt("Resolution (e.g. true positive – host isolated):");
    if (resolution) update(selected.id, { status: "closed", resolution });
  };

  return (
    <>
      <header>
        <h1>Threat<span>Lens</span> <span className="muted" style={{ fontSize: 13 }}>threat intelligence dashboard</span></h1>
        <div className="row">
          <button onClick={() => run("Feed", () => call("/feeds/ingest?source=sample", { method: "POST" }))}>Ingest CTI feed</button>
          <button onClick={() => run("Logs", () => call("/logs/ingest-sample", { method: "POST" }))}>Correlate firewall logs</button>
        </div>
      </header>
      {msg && <div className="muted" style={{ padding: "8px 24px" }}>{msg}</div>}

      <main>
        <Stat label="Indicators (IoCs)" value={stats?.indicators_total} />
        <Stat label="Alerts" value={stats?.alerts_total} />
        <Stat label="Open (new)" value={stats?.alerts_by_status?.new ?? 0} />
        <Stat label="Critical alerts" value={stats?.alerts_by_severity?.critical ?? 0} />

        <div className="card span-6">
          <h2>IoCs by type</h2>
          {Object.entries(stats?.indicators_by_type || {}).map(([k, v]) => (
            <div key={k} style={{ marginBottom: 8 }}>
              <div className="row"><span className="grow">{k}</span><b>{v}</b></div>
              <div className="bar"><div style={{ width: `${(v / stats.indicators_total) * 100}%` }} /></div>
            </div>
          ))}
        </div>

        <div className="card span-6">
          <h2>Threat actor map</h2>
          <ActorMap actors={stats?.actor_map || []} />
        </div>

        <div className="card span-8">
          <div className="row">
            <h2 className="grow">Alert triage queue</h2>
            <select value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="">all</option>
              <option value="new">new</option>
              <option value="investigating">investigating</option>
              <option value="closed">closed</option>
            </select>
          </div>
          <table>
            <thead><tr><th>#</th><th>Sev</th><th>Indicator</th><th>Host</th><th>Actor</th><th>Status</th><th>Assignee</th></tr></thead>
            <tbody>
              {alerts.map((a) => (
                <tr key={a.id} onClick={() => openAlert(a.id)} style={{ cursor: "pointer" }}>
                  <td>{a.id}</td>
                  <td><span className={`badge ${a.severity}`}>{a.severity}</span></td>
                  <td>{a.indicator_value}</td>
                  <td>{a.src_ip}</td>
                  <td>{a.actor || "–"}</td>
                  <td>{a.status}</td>
                  <td>{a.assignee || "–"}</td>
                </tr>
              ))}
              {!alerts.length && <tr><td colSpan="7" className="muted">No alerts yet – use the two buttons above.</td></tr>}
            </tbody>
          </table>
        </div>

        <div className="card span-4">
          <h2>Automated blocklist (confidence ≥ 70)</h2>
          <pre>{blocklist || "empty"}</pre>
          <p className="muted">Firewalls can poll <code>/blocklist</code> as a plain-text feed.</p>
          <a href={API + "/stix/bundle"} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>STIX 2.1 bundle ↗</a>
        </div>

        {selected && (
          <div className="card span-12">
            <div className="row">
              <h2 className="grow">Case #{selected.id}: {selected.indicator_value}</h2>
              <button className="ghost" onClick={() => setSelected(null)}>Close panel</button>
            </div>
            <div className="row" style={{ marginBottom: 10 }}>
              <span className={`badge ${selected.severity}`}>{selected.severity}</span>
              <span>confidence <b>{selected.confidence}</b></span>
              <span>status <b>{selected.status}</b></span>
              <span className="muted">host {selected.src_ip} → {selected.dest} at {selected.log_time}</span>
            </div>
            {selected.actor_profile && (
              <p><b>{selected.actor}</b> ({selected.actor_profile.country}, {selected.actor_profile.motivation}): {selected.actor_profile.description}</p>
            )}
            <div>MITRE ATT&CK: {selected.techniques.map((t) => <span className="tag" key={t.id}>{t.id} {t.name}</span>)}</div>
            <div className="row" style={{ margin: "12px 0" }}>
              <input value={analyst} onChange={(e) => setAnalyst(e.target.value)} placeholder="analyst" />
              <button onClick={() => update(selected.id, { assignee: analyst, status: "investigating" })}>Assign to me &amp; investigate</button>
              <button className="ghost" onClick={closeAlert}>Close with resolution</button>
            </div>
            {selected.resolution && <p>Resolution: {selected.resolution}</p>}
            <h2>Investigation notes</h2>
            {selected.notes.map((n) => (
              <div key={n.id}><b>{n.author}</b> <span className="muted">{n.created_at}</span>: {n.body}</div>
            ))}
            <div className="row" style={{ marginTop: 8 }}>
              <input className="grow" value={noteText} onChange={(e) => setNoteText(e.target.value)} placeholder="Add a note…" />
              <button onClick={addNote}>Add note</button>
            </div>
          </div>
        )}
      </main>
    </>
  );
}
