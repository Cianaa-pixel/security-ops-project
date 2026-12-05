import { useEffect, useState } from "react";

const LABELS = {
  cvss: "Severity score (CVSS)",
  epss: "Chance of exploitation (EPSS)",
  known_exploited: "Known to be exploited (CISA)",
};

export default function App() {
  const [findings, setFindings] = useState([]);
  const [error, setError] = useState("");

  useEffect(() => {
    fetch("http://localhost:8000/findings")
      .then((res) => res.json())
      .then(setFindings)
      .catch(() => setError("Cannot reach the backend"));
  }, []);

  return (
    <main>
      <h1>VulnTrack</h1>
      {error && <p>{error}</p>}
      <table>
        <thead>
          <tr>
            <th>Risk</th>
            <th>Why?</th>
            <th>CVE</th>
            <th>Severity</th>
            <th>Package</th>
            <th>Fix version</th>
            <th>Asset</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f) => (
            <tr key={f.id}>
              <td><strong>{f.risk}</strong></td>
              <td>
                <details>
                  <summary>Explain</summary>
                  {["cvss", "epss", "known_exploited"].map((k) => (
                    <div key={k}>{LABELS[k]}: +{f.why[k]}</div>
                  ))}
                  <div>Asset multiplier: x{f.why.asset_multiplier}</div>
                </details>
              </td>
              <td>{f.cve}</td>
              <td>{f.severity}</td>
              <td>{f.package}</td>
              <td>{f.fixed}</td>
              <td>{f.asset}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}