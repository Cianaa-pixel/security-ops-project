import { useEffect, useState } from "react";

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
            <th>Severity</th>
            <th>CVE</th>
            <th>CVSS</th>
            <th>EPSS</th>
            <th>Package</th>
            <th>Fix version</th>
            <th>Asset</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f) => (
            <tr key={f.id}>
              <td>{f.severity}</td>
              <td>{f.cve}</td>
              <td>{f.cvss ?? "-"}</td>
              <td>{f.epss != null ? (f.epss * 100).toFixed(1) + "%" : "-"}</td>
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