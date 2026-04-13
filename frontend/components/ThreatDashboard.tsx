// frontend/components/ThreatDashboard.tsx
// © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
// Real-Time Threat Dashboard – Live API Integration

"use client";

import { useEffect, useState, useCallback } from "react";
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer
} from "recharts";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

interface ThreatLog {
  id: number;
  endpoint: string;
  category: string;
  risk: string;
  details: string;
  timestamp: string;
}

interface ChartPoint {
  name: string;
  alerts: number;
  anomalies: number;
}

function buildChartData(logs: ThreatLog[]): ChartPoint[] {
  const buckets: Record<string, ChartPoint> = {};
  for (let h = 0; h < 24; h += 4) {
    const key = `${String(h).padStart(2, "0")}:00`;
    buckets[key] = { name: key, alerts: 0, anomalies: 0 };
  }
  logs.forEach((log) => {
    const hour = new Date(log.timestamp).getHours();
    const bucket = `${String(Math.floor(hour / 4) * 4).padStart(2, "0")}:00`;
    if (buckets[bucket]) {
      buckets[bucket].alerts += 1;
      if (log.risk === "High" || log.risk === "Critical") {
        buckets[bucket].anomalies += 1;
      }
    }
  });
  return Object.values(buckets);
}

export default function ThreatDashboard() {
  const [logs, setLogs] = useState<ThreatLog[]>([]);
  const [chartData, setChartData] = useState<ChartPoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string>("");

  const fetchData = useCallback(async () => {
    const token = localStorage.getItem("mcp_token");
    if (!token) { setError("Not authenticated"); setLoading(false); return; }
    try {
      const resp = await fetch(`${API_URL}/api/v1/reports`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!resp.ok) throw new Error(`API error: ${resp.status}`);
      const data: ThreatLog[] = await resp.json();
      setLogs(data);
      setChartData(buildChartData(data));
      setLastUpdated(new Date().toLocaleTimeString());
      setError(null);
    } catch (err: any) {
      setError(err.message || "Failed to load threat data");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 30000); // poll every 30s
    return () => clearInterval(interval);
  }, [fetchData]);

  const riskColor = (risk: string) =>
    ({ Critical: "#b71c1c", High: "#d32f2f", Medium: "#f57c00", Low: "#388e3c" }[risk] || "#757575");

  return (
    <div style={{ padding: "24px", fontFamily: "Inter, monospace", background: "#0a0a0a", minHeight: "100vh", color: "#e0e0e0" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 24 }}>
        <h2 style={{ color: "#d32f2f", margin: 0 }}>⚡ Real-Time Threat Metrics (24h)</h2>
        <div style={{ display: "flex", gap: 12, alignItems: "center" }}>
          {lastUpdated && <span style={{ fontSize: 12, color: "#757575" }}>Updated: {lastUpdated}</span>}
          <button onClick={fetchData} style={{ background: "#1a1a1a", color: "#d32f2f", border: "1px solid #d32f2f", padding: "6px 14px", borderRadius: 4, cursor: "pointer" }}>
            ↻ Refresh
          </button>
        </div>
      </div>

      {loading && <p style={{ color: "#1976d2" }}>⟳ Loading threat intelligence...</p>}
      {error && <p style={{ color: "#d32f2f" }}>⚠ {error}</p>}

      {!loading && !error && (
        <>
          {/* Summary Cards */}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 16, marginBottom: 24 }}>
            {["Critical", "High", "Medium", "Low"].map((risk) => {
              const count = logs.filter((l) => l.risk === risk).length;
              return (
                <div key={risk} style={{ background: "#121212", border: `1px solid ${riskColor(risk)}`, borderRadius: 8, padding: 16 }}>
                  <div style={{ fontSize: 12, color: "#757575", textTransform: "uppercase" }}>{risk}</div>
                  <div style={{ fontSize: 32, fontWeight: 700, color: riskColor(risk) }}>{count}</div>
                </div>
              );
            })}
          </div>

          {/* Chart */}
          <div style={{ background: "#121212", borderRadius: 8, padding: 16, marginBottom: 24 }}>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1a1a1a" />
                <XAxis dataKey="name" stroke="#757575" />
                <YAxis stroke="#757575" />
                <Tooltip contentStyle={{ background: "#1a1a1a", border: "1px solid #333" }} />
                <Legend />
                <Bar dataKey="alerts" fill="#d32f2f" name="Threat Alerts" radius={[2, 2, 0, 0]} />
                <Bar dataKey="anomalies" fill="#1976d2" name="High-Risk Events" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>

          {/* Recent Logs Table */}
          <div style={{ background: "#121212", borderRadius: 8, overflow: "hidden" }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
              <thead>
                <tr style={{ background: "#1a1a1a", color: "#757575" }}>
                  {["#", "Endpoint", "Category", "Risk", "Timestamp"].map((h) => (
                    <th key={h} style={{ padding: "10px 16px", textAlign: "left", borderBottom: "1px solid #333" }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {logs.slice(0, 20).map((log) => (
                  <tr key={log.id} style={{ borderBottom: "1px solid #1a1a1a" }}>
                    <td style={{ padding: "8px 16px", color: "#555" }}>{log.id}</td>
                    <td style={{ padding: "8px 16px" }}>{log.endpoint}</td>
                    <td style={{ padding: "8px 16px" }}>{log.category}</td>
                    <td style={{ padding: "8px 16px" }}>
                      <span style={{ color: riskColor(log.risk), fontWeight: 600 }}>{log.risk}</span>
                    </td>
                    <td style={{ padding: "8px 16px", color: "#555", fontSize: 12 }}>
                      {new Date(log.timestamp).toLocaleString()}
                    </td>
                  </tr>
                ))}
                {logs.length === 0 && (
                  <tr><td colSpan={5} style={{ padding: 24, textAlign: "center", color: "#555" }}>No threat logs found.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
