// frontend/components/ThreatDashboard.tsx
// © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
// SOC Dashboard v4.0 – WebSocket Live Feed + AI Security Hub + MCP Tool Runner

"use client";

import { useEffect, useState, useCallback, useRef } from "react";
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend,
  ResponsiveContainer, LineChart, Line, PieChart, Pie, Cell,
} from "recharts";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
const WS_URL  = (API_URL.replace(/^http/, "ws")) + "/api/v1/ws/threats";

// ─── Types ────────────────────────────────────────────────────────────────────
interface ThreatLog {
  id: number;
  endpoint: string;
  source_ip: string;
  category: string;
  risk: string;
  risk_score: number;
  details: string;
  timestamp: string;
}

interface MCPStats {
  total_tools: number;
  total_executions: number;
  exec_counts: Record<string, number>;
  version: string;
}

interface LiveEvent {
  id: string;
  tool: string;
  status: string;
  timestamp: string;
  summary: string;
}

interface AIAnalyzeResult {
  tool_selected: string;
  risk_level: string;
  summary: string;
  recommended_actions: string[];
  technical_output: Record<string, unknown>;
}

interface ToolInfo {
  name: string;
  description: string;
  category: string;
}

// ─── Palette ──────────────────────────────────────────────────────────────────
const RISK_COLOR: Record<string, string> = {
  critical: "#b71c1c", high: "#d32f2f", medium: "#f57c00",
  low: "#388e3c", none: "#424242", internal: "#1976d2",
};
const riskColor = (r: string) => RISK_COLOR[r?.toLowerCase()] ?? "#757575";
const PIE_COLORS = ["#b71c1c", "#d32f2f", "#f57c00", "#388e3c", "#1976d2"];

// ─── Utility: build 24-h chart buckets ───────────────────────────────────────
function buildChartData(logs: ThreatLog[]) {
  const buckets: Record<string, { name: string; alerts: number; critical: number; score: number }> = {};
  for (let h = 0; h < 24; h += 4) {
    const key = `${String(h).padStart(2, "0")}:00`;
    buckets[key] = { name: key, alerts: 0, critical: 0, score: 0 };
  }
  logs.forEach((log) => {
    const hour  = new Date(log.timestamp).getHours();
    const bucket = `${String(Math.floor(hour / 4) * 4).padStart(2, "0")}:00`;
    if (buckets[bucket]) {
      buckets[bucket].alerts  += 1;
      buckets[bucket].score   += log.risk_score ?? 0;
      if (log.risk?.toLowerCase() === "critical" || log.risk?.toLowerCase() === "high")
        buckets[bucket].critical += 1;
    }
  });
  return Object.values(buckets);
}

// ─── Utility: risk distribution for pie ──────────────────────────────────────
function buildPieData(logs: ThreatLog[]) {
  const counts: Record<string, number> = {};
  logs.forEach((l) => { counts[l.risk] = (counts[l.risk] ?? 0) + 1; });
  return Object.entries(counts).map(([name, value]) => ({ name, value }));
}

// ─── Sub-components ───────────────────────────────────────────────────────────

function StatCard({ label, value, color, sub }: { label: string; value: string | number; color: string; sub?: string }) {
  return (
    <div style={{ background: "#121212", border: `1px solid ${color}22`, borderRadius: 8, padding: "16px 20px", minWidth: 130 }}>
      <div style={{ fontSize: 11, color: "#555", textTransform: "uppercase", letterSpacing: 1, marginBottom: 4 }}>{label}</div>
      <div style={{ fontSize: 32, fontWeight: 700, color, lineHeight: 1 }}>{value}</div>
      {sub && <div style={{ fontSize: 11, color: "#555", marginTop: 6 }}>{sub}</div>}
    </div>
  );
}

function Badge({ text, color }: { text: string; color: string }) {
  return (
    <span style={{ background: `${color}22`, color, border: `1px solid ${color}44`, borderRadius: 4, padding: "2px 8px", fontSize: 11, fontWeight: 600, textTransform: "uppercase" }}>
      {text}
    </span>
  );
}

function SectionHeader({ title, right }: { title: string; right?: React.ReactNode }) {
  return (
    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
      <h3 style={{ margin: 0, color: "#e0e0e0", fontSize: 14, fontWeight: 600, letterSpacing: 0.5 }}>{title}</h3>
      {right}
    </div>
  );
}

// ─── Main Dashboard ───────────────────────────────────────────────────────────
export default function ThreatDashboard() {
  const [logs, setLogs]           = useState<ThreatLog[]>([]);
  const [stats, setStats]         = useState<MCPStats | null>(null);
  const [tools, setTools]         = useState<ToolInfo[]>([]);
  const [liveEvents, setLiveEvents] = useState<LiveEvent[]>([]);
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState("");
  const [wsStatus, setWsStatus]   = useState<"connecting" | "connected" | "disconnected">("disconnected");
  const [activeTab, setActiveTab] = useState<"dashboard" | "tools" | "ai">("dashboard");

  // MCP Tool Runner state
  const [selectedTool, setSelectedTool] = useState("soc_triage");
  const [toolArgs, setToolArgs]         = useState('{"target": "192.168.1.1"}');
  const [toolResult, setToolResult]     = useState<Record<string, unknown> | null>(null);
  const [toolRunning, setToolRunning]   = useState(false);
  const [toolError, setToolError]       = useState<string | null>(null);

  // AI Hub state
  const [aiQuery, setAiQuery]           = useState("");
  const [aiResult, setAiResult]         = useState<AIAnalyzeResult | null>(null);
  const [aiRunning, setAiRunning]       = useState(false);
  const [aiError, setAiError]           = useState<string | null>(null);

  const wsRef     = useRef<WebSocket | null>(null);
  const retryRef  = useRef<ReturnType<typeof setTimeout> | null>(null);
  const token     = typeof window !== "undefined" ? localStorage.getItem("mcp_token") : null;
  const authHeader = { Authorization: `Bearer ${token}` } as Record<string, string>;

  // ── Fetch core data ──────────────────────────────────────────────────────
  const fetchData = useCallback(async () => {
    if (!token) return;
    try {
      const [reportsResp, statsResp, toolsResp] = await Promise.allSettled([
        fetch(`${API_URL}/api/v1/reports`, { headers: authHeader }),
        fetch(`${API_URL}/api/v1/tools`,   { headers: authHeader }),
        fetch(`${API_URL}/api/v1/tools`,   { headers: authHeader }),
      ]);

      if (reportsResp.status === "fulfilled" && reportsResp.value.ok) {
        const d = await reportsResp.value.json();
        const results: ThreatLog[] = Array.isArray(d) ? d : (d.results ?? []);
        setLogs(results);
      }

      if (statsResp.status === "fulfilled" && statsResp.value.ok) {
        const d = await statsResp.value.json();
        if (d.tools) {
          const toolList: ToolInfo[] = Object.entries(d.tools).map(([name, info]: [string, any]) => ({
            name,
            description: info.description ?? name,
            category: info.category ?? "general",
          }));
          setTools(toolList);
          // Build stats from tools endpoint
          setStats({
            total_tools: d.total ?? toolList.length,
            total_executions: d.total_executions ?? 0,
            exec_counts: d.exec_counts ?? {},
            version: d.version ?? "4.0.0",
          });
        }
      }

      setLastUpdated(new Date().toLocaleTimeString());
      setError(null);
    } catch (err: any) {
      setError(err.message ?? "Failed to load data");
    } finally {
      setLoading(false);
    }
  }, [token]);

  // ── WebSocket live feed ──────────────────────────────────────────────────
  const connectWS = useCallback(() => {
    if (!token) return;
    if (wsRef.current?.readyState === WebSocket.OPEN) return;

    setWsStatus("connecting");
    const ws = new WebSocket(`${WS_URL}?token=${encodeURIComponent(token)}`);
    wsRef.current = ws;

    ws.onopen  = () => setWsStatus("connected");
    ws.onclose = () => {
      setWsStatus("disconnected");
      // Auto-reconnect after 5 seconds
      retryRef.current = setTimeout(connectWS, 5000);
    };
    ws.onerror = () => {
      // WebSocket not available — fall back to polling gracefully
      setWsStatus("disconnected");
      ws.close();
    };
    ws.onmessage = (evt) => {
      try {
        const event: LiveEvent = JSON.parse(evt.data);
        setLiveEvents((prev) => [event, ...prev].slice(0, 50));
      } catch { /* ignore malformed frames */ }
    };
  }, [token]);

  useEffect(() => {
    fetchData();
    const pollInterval = setInterval(fetchData, 30_000);
    connectWS();
    return () => {
      clearInterval(pollInterval);
      if (retryRef.current) clearTimeout(retryRef.current);
      wsRef.current?.close();
    };
  }, [fetchData, connectWS]);

  // ── MCP Tool Runner ──────────────────────────────────────────────────────
  const runTool = async () => {
    setToolRunning(true);
    setToolError(null);
    setToolResult(null);
    try {
      let args: Record<string, unknown>;
      try { args = JSON.parse(toolArgs); }
      catch { throw new Error("Invalid JSON in args"); }

      const resp = await fetch(`${API_URL}/api/v1/mcp/run`, {
        method: "POST",
        headers: { ...authHeader, "Content-Type": "application/json" },
        body: JSON.stringify({ tool: selectedTool, args }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail ?? `HTTP ${resp.status}`);
      setToolResult(data);
    } catch (err: any) {
      setToolError(err.message ?? "Tool execution failed");
    } finally {
      setToolRunning(false);
    }
  };

  // ── AI Hub Analyze ───────────────────────────────────────────────────────
  const runAI = async () => {
    if (!aiQuery.trim()) return;
    setAiRunning(true);
    setAiError(null);
    setAiResult(null);
    try {
      const resp = await fetch(`${API_URL}/api/v1/ai/analyze`, {
        method: "POST",
        headers: { ...authHeader, "Content-Type": "application/json" },
        body: JSON.stringify({ message: aiQuery, context: {} }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail ?? `HTTP ${resp.status}`);
      setAiResult(data);
    } catch (err: any) {
      setAiError(err.message ?? "AI analysis failed");
    } finally {
      setAiRunning(false);
    }
  };

  // ─── Derived data ────────────────────────────────────────────────────────
  const chartData = buildChartData(logs);
  const pieData   = buildPieData(logs);
  const critCount = logs.filter((l) => l.risk?.toLowerCase() === "critical").length;
  const highCount = logs.filter((l) => l.risk?.toLowerCase() === "high").length;
  const totalScore = logs.reduce((acc, l) => acc + (l.risk_score ?? 0), 0);
  const avgScore   = logs.length ? (totalScore / logs.length).toFixed(1) : "0.0";

  const wsColor = { connecting: "#f57c00", connected: "#388e3c", disconnected: "#555" }[wsStatus];
  const wsLabel = { connecting: "WS: CONNECTING", connected: "WS: LIVE", disconnected: "WS: POLLING" }[wsStatus];

  // ─── Tab navigation ───────────────────────────────────────────────────────
  const tabStyle = (tab: string) => ({
    padding: "8px 20px",
    background: activeTab === tab ? "#1a1a1a" : "transparent",
    color: activeTab === tab ? "#d32f2f" : "#757575",
    border: "none",
    borderBottom: activeTab === tab ? "2px solid #d32f2f" : "2px solid transparent",
    cursor: "pointer",
    fontSize: 13,
    fontWeight: 600,
    letterSpacing: 0.5,
    transition: "all 0.15s",
  });

  // ─── Render ───────────────────────────────────────────────────────────────
  return (
    <div style={{ padding: "0 0 40px", fontFamily: "Inter, 'JetBrains Mono', monospace", background: "#0a0a0a", minHeight: "100vh", color: "#e0e0e0" }}>

      {/* Sub-header */}
      <div style={{ background: "#121212", borderBottom: "1px solid #1a1a1a", padding: "0 32px", display: "flex", gap: 4 }}>
        <button style={tabStyle("dashboard")} onClick={() => setActiveTab("dashboard")}>📊 SOC Dashboard</button>
        <button style={tabStyle("tools")}     onClick={() => setActiveTab("tools")}>⚙ MCP Tool Runner</button>
        <button style={tabStyle("ai")}        onClick={() => setActiveTab("ai")}>🤖 AI Security Hub</button>
        <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 12, fontSize: 12 }}>
          <span style={{ color: wsColor, fontWeight: 600 }}>● {wsLabel}</span>
          <span style={{ color: "#555" }}>v4.0.0</span>
          {lastUpdated && <span style={{ color: "#555" }}>Updated {lastUpdated}</span>}
          <button onClick={fetchData} style={{ background: "#1a1a1a", color: "#d32f2f", border: "1px solid #d32f2f22", padding: "4px 12px", borderRadius: 4, cursor: "pointer", fontSize: 11 }}>
            ↻ Refresh
          </button>
        </div>
      </div>

      <div style={{ padding: "24px 32px" }}>

        {loading && (
          <div style={{ textAlign: "center", padding: 60, color: "#555" }}>
            <div style={{ fontSize: 32, marginBottom: 12 }}>⟳</div>
            <div>Loading threat intelligence...</div>
          </div>
        )}

        {error && !loading && (
          <div style={{ background: "#1a0000", border: "1px solid #d32f2f44", borderRadius: 8, padding: 16, marginBottom: 20, color: "#d32f2f", fontSize: 13 }}>
            ⚠ {error}
            <button onClick={fetchData} style={{ marginLeft: 12, background: "transparent", color: "#d32f2f", border: "1px solid #d32f2f", padding: "4px 12px", borderRadius: 4, cursor: "pointer", fontSize: 12 }}>
              Retry
            </button>
          </div>
        )}

        {/* ═══════════════════════════════════════════════ DASHBOARD TAB */}
        {activeTab === "dashboard" && !loading && (
          <>
            {/* Stat cards */}
            <div style={{ display: "flex", gap: 16, marginBottom: 24, flexWrap: "wrap" }}>
              <StatCard label="Total Events"   value={logs.length}                color="#1976d2"  sub="last 24h" />
              <StatCard label="Critical"       value={critCount}                  color="#b71c1c"  sub="immediate action" />
              <StatCard label="High Risk"      value={highCount}                  color="#d32f2f"  sub="investigate" />
              <StatCard label="Avg Risk Score" value={avgScore}                   color="#f57c00"  sub="0–100 scale" />
              <StatCard label="MCP Tools"      value={stats?.total_tools ?? 12}  color="#388e3c"  sub="registered" />
              <StatCard label="Executions"     value={stats?.total_executions ?? 0} color="#9c27b0" sub="total" />
            </div>

            {/* Charts row */}
            <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 16, marginBottom: 24 }}>
              {/* 24h bar chart */}
              <div style={{ background: "#121212", border: "1px solid #1a1a1a", borderRadius: 8, padding: 20 }}>
                <SectionHeader title="⚡ Threat Timeline (24h)" />
                <ResponsiveContainer width="100%" height={240}>
                  <BarChart data={chartData} barGap={2}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1a1a1a" />
                    <XAxis dataKey="name" stroke="#555" tick={{ fontSize: 11 }} />
                    <YAxis stroke="#555" tick={{ fontSize: 11 }} />
                    <Tooltip contentStyle={{ background: "#121212", border: "1px solid #333", fontSize: 12 }} />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Bar dataKey="alerts"   fill="#1976d2" name="All Alerts"    radius={[2, 2, 0, 0]} />
                    <Bar dataKey="critical" fill="#d32f2f" name="Critical+High" radius={[2, 2, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>

              {/* Risk distribution pie */}
              <div style={{ background: "#121212", border: "1px solid #1a1a1a", borderRadius: 8, padding: 20 }}>
                <SectionHeader title="🎯 Risk Distribution" />
                {pieData.length > 0 ? (
                  <ResponsiveContainer width="100%" height={240}>
                    <PieChart>
                      <Pie data={pieData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={90} label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`} labelLine={false} fontSize={11}>
                        {pieData.map((_, i) => <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />)}
                      </Pie>
                      <Tooltip contentStyle={{ background: "#121212", border: "1px solid #333", fontSize: 12 }} />
                    </PieChart>
                  </ResponsiveContainer>
                ) : (
                  <div style={{ height: 240, display: "flex", alignItems: "center", justifyContent: "center", color: "#555" }}>
                    No data
                  </div>
                )}
              </div>
            </div>

            {/* Live event feed + threat table */}
            <div style={{ display: "grid", gridTemplateColumns: "1fr 2fr", gap: 16 }}>
              {/* WebSocket live feed */}
              <div style={{ background: "#121212", border: "1px solid #1a1a1a", borderRadius: 8, padding: 20 }}>
                <SectionHeader title="📡 Live Event Feed" right={<span style={{ fontSize: 11, color: wsColor }}>● {wsStatus.toUpperCase()}</span>} />
                <div style={{ height: 320, overflowY: "auto", display: "flex", flexDirection: "column", gap: 6 }}>
                  {liveEvents.length === 0 ? (
                    <div style={{ color: "#555", fontSize: 13, textAlign: "center", marginTop: 40 }}>
                      {wsStatus === "connected" ? "Waiting for events..." : "WebSocket offline — polling active"}
                    </div>
                  ) : (
                    liveEvents.map((ev) => (
                      <div key={ev.id} style={{ background: "#0d0d0d", borderLeft: `3px solid ${ev.status === "success" ? "#388e3c" : "#d32f2f"}`, borderRadius: 4, padding: "8px 12px" }}>
                        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, marginBottom: 2 }}>
                          <span style={{ color: "#e0e0e0", fontWeight: 600 }}>{ev.tool}</span>
                          <span style={{ color: "#555" }}>{new Date(ev.timestamp).toLocaleTimeString()}</span>
                        </div>
                        <div style={{ fontSize: 11, color: "#757575" }}>{ev.summary?.slice(0, 80)}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Threat log table */}
              <div style={{ background: "#121212", border: "1px solid #1a1a1a", borderRadius: 8, overflow: "hidden" }}>
                <div style={{ padding: "16px 20px" }}>
                  <SectionHeader title="🔴 Recent Threat Logs" right={<span style={{ fontSize: 11, color: "#555" }}>{logs.length} records</span>} />
                </div>
                <div style={{ overflowX: "auto" }}>
                  <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                    <thead>
                      <tr style={{ background: "#0d0d0d" }}>
                        {["ID", "Source IP", "Category", "Risk", "Score", "Timestamp"].map((h) => (
                          <th key={h} style={{ padding: "8px 14px", textAlign: "left", color: "#555", fontWeight: 600, borderBottom: "1px solid #1a1a1a", letterSpacing: 0.5, fontSize: 11 }}>{h}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {logs.slice(0, 15).map((log) => (
                        <tr key={log.id} style={{ borderBottom: "1px solid #0d0d0d" }}>
                          <td style={{ padding: "8px 14px", color: "#555" }}>#{log.id}</td>
                          <td style={{ padding: "8px 14px", fontFamily: "monospace" }}>{log.source_ip || log.endpoint || "—"}</td>
                          <td style={{ padding: "8px 14px" }}>{log.category || "—"}</td>
                          <td style={{ padding: "8px 14px" }}><Badge text={log.risk || "—"} color={riskColor(log.risk)} /></td>
                          <td style={{ padding: "8px 14px", color: riskColor(log.risk), fontWeight: 600 }}>{log.risk_score?.toFixed(1) ?? "—"}</td>
                          <td style={{ padding: "8px 14px", color: "#555" }}>{new Date(log.timestamp).toLocaleString()}</td>
                        </tr>
                      ))}
                      {logs.length === 0 && (
                        <tr><td colSpan={6} style={{ padding: 32, textAlign: "center", color: "#555" }}>No threat logs. System clean or awaiting data.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </>
        )}

        {/* ═══════════════════════════════════════════════ TOOL RUNNER TAB */}
        {activeTab === "tools" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20 }}>
            {/* Left: Tool selector + args */}
            <div style={{ background: "#121212", border: "1px solid #1a1a1a", borderRadius: 8, padding: 24 }}>
              <SectionHeader title="⚙ MCP Tool Runner" />

              <div style={{ marginBottom: 16 }}>
                <label style={{ display: "block", marginBottom: 6, fontSize: 11, color: "#555", letterSpacing: 0.5 }}>SELECT TOOL</label>
                <select
                  value={selectedTool}
                  onChange={(e) => {
                    setSelectedTool(e.target.value);
                    setToolResult(null);
                    setToolError(null);
                  }}
                  style={{ width: "100%", background: "#0a0a0a", border: "1px solid #333", color: "#e0e0e0", padding: "10px 12px", borderRadius: 4, fontSize: 13 }}
                >
                  {tools.length > 0
                    ? tools.map((t) => <option key={t.name} value={t.name}>{t.name} — {t.category}</option>)
                    : ["soc_triage","threat_intel","anomaly_detection","yara_scan","pentest","network_recon","log_correlation","vulnerability_score","file_forensics","lateral_movement","ioc_extract","risk_score"].map((n) => (
                        <option key={n} value={n}>{n}</option>
                      ))
                  }
                </select>
              </div>

              {/* Quick-fill args templates */}
              <div style={{ marginBottom: 8, display: "flex", gap: 8, flexWrap: "wrap" }}>
                {[
                  { label: "IP Target", args: '{"target": "192.168.1.100"}' },
                  { label: "IOC Scan",  args: '{"indicator": "8.8.8.8", "type": "ip"}' },
                  { label: "Log Scan",  args: '{"logs": ["failed login", "sudo exec", "x".repeat(200)]}' },
                  { label: "Risk Asset",args: '{"asset": "webserver-01", "open_ports": [80, 443, 22], "vulnerabilities": [], "exposure": "internet", "last_patched_days": 45, "critical_data": true}' },
                ].map((t) => (
                  <button key={t.label} onClick={() => setToolArgs(t.args)} style={{ background: "#1a1a1a", color: "#757575", border: "1px solid #333", padding: "4px 10px", borderRadius: 4, cursor: "pointer", fontSize: 11 }}>
                    {t.label}
                  </button>
                ))}
              </div>

              <div style={{ marginBottom: 20 }}>
                <label style={{ display: "block", marginBottom: 6, fontSize: 11, color: "#555", letterSpacing: 0.5 }}>ARGUMENTS (JSON)</label>
                <textarea
                  value={toolArgs}
                  onChange={(e) => setToolArgs(e.target.value)}
                  rows={8}
                  style={{ width: "100%", background: "#0a0a0a", border: "1px solid #333", color: "#e0e0e0", padding: "10px 12px", borderRadius: 4, fontSize: 12, fontFamily: "monospace", boxSizing: "border-box", resize: "vertical" }}
                />
              </div>

              {toolError && (
                <div style={{ background: "#1a0000", border: "1px solid #d32f2f44", borderRadius: 4, padding: "10px 14px", color: "#d32f2f", fontSize: 12, marginBottom: 16 }}>
                  ⚠ {toolError}
                </div>
              )}

              <button
                onClick={runTool}
                disabled={toolRunning}
                style={{ width: "100%", background: toolRunning ? "#333" : "#d32f2f", color: "#fff", border: "none", padding: "12px", borderRadius: 4, cursor: toolRunning ? "not-allowed" : "pointer", fontWeight: 600, fontSize: 14, letterSpacing: 0.5 }}
              >
                {toolRunning ? "⟳ Executing..." : `▶ Run ${selectedTool}`}
              </button>
            </div>

            {/* Right: Result */}
            <div style={{ background: "#121212", border: "1px solid #1a1a1a", borderRadius: 8, padding: 24 }}>
              <SectionHeader title="📋 Execution Result" right={toolResult ? <Badge text={(toolResult.status as string) ?? "done"} color="#388e3c" /> : undefined} />
              {toolResult ? (
                <>
                  {toolResult.execution_id && (
                    <div style={{ marginBottom: 12, fontSize: 11, color: "#555" }}>
                      Execution ID: <span style={{ fontFamily: "monospace", color: "#757575" }}>{toolResult.execution_id as string}</span>
                    </div>
                  )}
                  <pre style={{ background: "#0a0a0a", border: "1px solid #1a1a1a", borderRadius: 4, padding: 16, fontSize: 11, color: "#b0b0b0", overflow: "auto", maxHeight: 440, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                    {JSON.stringify(toolResult.result ?? toolResult, null, 2)}
                  </pre>
                </>
              ) : (
                <div style={{ height: 360, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", color: "#555", gap: 12 }}>
                  <div style={{ fontSize: 40 }}>⚡</div>
                  <div style={{ fontSize: 13 }}>Select a tool and run it to see results here</div>
                </div>
              )}

              {/* Tool info */}
              {tools.length > 0 && (
                <div style={{ marginTop: 16, padding: "12px 14px", background: "#0d0d0d", borderRadius: 4, fontSize: 12, color: "#757575" }}>
                  {tools.find((t) => t.name === selectedTool)?.description ?? ""}
                </div>
              )}
            </div>
          </div>
        )}

        {/* ═══════════════════════════════════════════════ AI HUB TAB */}
        {activeTab === "ai" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20 }}>
            {/* Left: query */}
            <div style={{ background: "#121212", border: "1px solid #1a1a1a", borderRadius: 8, padding: 24 }}>
              <SectionHeader title="🤖 AI Security Hub" />
              <p style={{ fontSize: 13, color: "#757575", marginTop: 0 }}>
                Describe a security task in natural language. The AI will select the optimal MCP tool, execute it, and deliver a risk-scored analysis with remediation actions.
              </p>

              {/* Example prompts */}
              <div style={{ marginBottom: 12 }}>
                <div style={{ fontSize: 11, color: "#555", marginBottom: 6, letterSpacing: 0.5 }}>EXAMPLE QUERIES</div>
                {[
                  "Check threat intel for IP 192.168.100.5",
                  "Scan logs for anomalies: failed login, brute force patterns",
                  "Triage the incident on host webserver-prod-01",
                  "Calculate risk score for exposed database server",
                ].map((q) => (
                  <button key={q} onClick={() => setAiQuery(q)} style={{ display: "block", width: "100%", textAlign: "left", background: "#0d0d0d", border: "1px solid #1a1a1a", color: "#757575", padding: "8px 12px", borderRadius: 4, cursor: "pointer", fontSize: 12, marginBottom: 6 }}>
                    → {q}
                  </button>
                ))}
              </div>

              <textarea
                value={aiQuery}
                onChange={(e) => setAiQuery(e.target.value)}
                placeholder="Describe the security task..."
                rows={5}
                style={{ width: "100%", background: "#0a0a0a", border: "1px solid #333", color: "#e0e0e0", padding: "10px 12px", borderRadius: 4, fontSize: 13, boxSizing: "border-box", resize: "vertical", marginBottom: 16 }}
              />

              {aiError && (
                <div style={{ background: "#1a0000", border: "1px solid #d32f2f44", borderRadius: 4, padding: "10px 14px", color: "#d32f2f", fontSize: 12, marginBottom: 16 }}>
                  ⚠ {aiError}
                </div>
              )}

              <button
                onClick={runAI}
                disabled={aiRunning || !aiQuery.trim()}
                style={{ width: "100%", background: aiRunning ? "#333" : "#1976d2", color: "#fff", border: "none", padding: "12px", borderRadius: 4, cursor: aiRunning ? "not-allowed" : "pointer", fontWeight: 600, fontSize: 14, letterSpacing: 0.5 }}
              >
                {aiRunning ? "⟳ Analyzing..." : "🤖 Analyze with AI"}
              </button>
            </div>

            {/* Right: AI result */}
            <div style={{ background: "#121212", border: "1px solid #1a1a1a", borderRadius: 8, padding: 24 }}>
              <SectionHeader title="📊 Analysis Result" right={aiResult ? <Badge text={aiResult.risk_level} color={riskColor(aiResult.risk_level)} /> : undefined} />

              {aiResult ? (
                <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
                  {/* Tool selected */}
                  <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
                    <span style={{ fontSize: 11, color: "#555" }}>TOOL SELECTED</span>
                    <Badge text={aiResult.tool_selected} color="#1976d2" />
                  </div>

                  {/* Summary */}
                  <div style={{ background: "#0d0d0d", borderRadius: 4, padding: "14px 16px" }}>
                    <div style={{ fontSize: 11, color: "#555", marginBottom: 8, letterSpacing: 0.5 }}>AI SUMMARY</div>
                    <p style={{ fontSize: 13, color: "#e0e0e0", margin: 0, lineHeight: 1.6 }}>{aiResult.summary}</p>
                  </div>

                  {/* Recommended actions */}
                  {aiResult.recommended_actions?.length > 0 && (
                    <div>
                      <div style={{ fontSize: 11, color: "#555", marginBottom: 8, letterSpacing: 0.5 }}>RECOMMENDED ACTIONS</div>
                      {aiResult.recommended_actions.map((action, i) => (
                        <div key={i} style={{ display: "flex", gap: 10, marginBottom: 6, alignItems: "flex-start" }}>
                          <span style={{ color: "#d32f2f", fontWeight: 700, minWidth: 18 }}>{i + 1}.</span>
                          <span style={{ fontSize: 13, color: "#c0c0c0", lineHeight: 1.5 }}>{action}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Technical output collapsible */}
                  <details>
                    <summary style={{ cursor: "pointer", fontSize: 12, color: "#555", userSelect: "none" }}>Technical Output</summary>
                    <pre style={{ background: "#0a0a0a", border: "1px solid #1a1a1a", borderRadius: 4, padding: 14, fontSize: 11, color: "#b0b0b0", overflow: "auto", maxHeight: 240, whiteSpace: "pre-wrap", marginTop: 8 }}>
                      {JSON.stringify(aiResult.technical_output ?? {}, null, 2)}
                    </pre>
                  </details>
                </div>
              ) : (
                <div style={{ height: 360, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", color: "#555", gap: 12 }}>
                  <div style={{ fontSize: 40 }}>🤖</div>
                  <div style={{ fontSize: 13 }}>Describe a threat scenario to get AI-powered analysis</div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
