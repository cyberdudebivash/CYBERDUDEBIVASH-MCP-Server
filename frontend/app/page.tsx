// frontend/app/page.tsx
// © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
// MCP Server SOC Dashboard v4.0 – Next.js App Router

"use client";

import { useEffect, useState } from "react";
import ThreatDashboard from "@/components/ThreatDashboard";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

interface HealthData {
  status: string;
  version: string;
  checks: Record<string, string>;
}

export default function Home() {
  const [authenticated, setAuthenticated] = useState(false);
  const [username, setUsername]           = useState("");
  const [password, setPassword]           = useState("");
  const [loginError, setLoginError]       = useState("");
  const [loginLoading, setLoginLoading]   = useState(false);
  const [health, setHealth]               = useState<HealthData | null>(null);
  const [serverStatus, setServerStatus]   = useState<"checking" | "up" | "degraded" | "down">("checking");

  useEffect(() => {
    // Restore session from localStorage
    const token = localStorage.getItem("mcp_token");
    if (token) setAuthenticated(true);

    // Health probe
    fetch(`${API_URL}/api/v1/health`)
      .then(async (r) => {
        const d: HealthData = await r.json().catch(() => ({ status: r.ok ? "operational" : "down", version: "—", checks: {} }));
        setHealth(d);
        setServerStatus(d.status === "operational" ? "up" : d.status === "degraded" ? "degraded" : "down");
      })
      .catch(() => setServerStatus("down"));
  }, []);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError("");
    setLoginLoading(true);
    try {
      const body = new URLSearchParams({ username, password });
      const resp = await fetch(`${API_URL}/api/v1/token`, {
        method: "POST",
        body,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
      });
      if (!resp.ok) {
        setLoginError(resp.status === 401 ? "Invalid credentials" : `Server error: ${resp.status}`);
        return;
      }
      const data = await resp.json();
      localStorage.setItem("mcp_token", data.access_token);
      setAuthenticated(true);
    } catch {
      setLoginError("Cannot connect to MCP server. Is it running?");
    } finally {
      setLoginLoading(false);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem("mcp_token");
    setAuthenticated(false);
  };

  const statusConfig = {
    checking: { color: "#f57c00", label: "CHECKING",  dot: "○" },
    up:       { color: "#388e3c", label: "ONLINE",    dot: "●" },
    degraded: { color: "#f57c00", label: "DEGRADED",  dot: "●" },
    down:     { color: "#d32f2f", label: "OFFLINE",   dot: "●" },
  }[serverStatus];

  return (
    <div style={{ minHeight: "100vh", background: "#0a0a0a", color: "#e0e0e0", fontFamily: "Inter, 'JetBrains Mono', monospace" }}>

      {/* ── Header ──────────────────────────────────────────────────────── */}
      <header style={{ background: "#121212", borderBottom: "1px solid #1a1a1a", padding: "0 32px", height: 56, display: "flex", alignItems: "center", justifyContent: "space-between", position: "sticky", top: 0, zIndex: 100 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
          <div>
            <span style={{ color: "#d32f2f", fontWeight: 700, fontSize: 16, letterSpacing: 0.5 }}>⬡ CYBERDUDEBIVASH</span>
            <span style={{ color: "#333", margin: "0 8px" }}>|</span>
            <span style={{ color: "#555", fontSize: 12 }}>MCP Server v4.0.0</span>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 20 }}>
          {/* Server health pill */}
          <div style={{ display: "flex", alignItems: "center", gap: 6, background: "#0d0d0d", border: `1px solid ${statusConfig.color}44`, borderRadius: 20, padding: "4px 12px", fontSize: 11 }}>
            <span style={{ color: statusConfig.color }}>{statusConfig.dot}</span>
            <span style={{ color: statusConfig.color, fontWeight: 600 }}>{statusConfig.label}</span>
            {health?.version && <span style={{ color: "#555" }}>v{health.version}</span>}
          </div>

          {authenticated && (
            <button
              onClick={handleLogout}
              style={{ background: "transparent", color: "#d32f2f", border: "1px solid #d32f2f33", padding: "4px 14px", borderRadius: 4, cursor: "pointer", fontSize: 12, fontWeight: 600 }}
            >
              Logout
            </button>
          )}
        </div>
      </header>

      {/* ── Main content ─────────────────────────────────────────────────── */}
      <main>
        {!authenticated ? (
          /* ── Login screen ─────────────────────────────────────────────── */
          <div style={{ display: "flex", flexDirection: "column", justifyContent: "center", alignItems: "center", minHeight: "calc(100vh - 56px)", padding: 24 }}>
            <div style={{ background: "#121212", border: "1px solid #1a1a1a", borderRadius: 12, padding: "40px 44px", width: "100%", maxWidth: 400 }}>
              <div style={{ marginBottom: 32, textAlign: "center" }}>
                <div style={{ fontSize: 36, marginBottom: 8 }}>🔐</div>
                <h2 style={{ color: "#e0e0e0", margin: 0, fontSize: 20, fontWeight: 700 }}>MCP Authentication</h2>
                <p style={{ color: "#555", fontSize: 13, margin: "8px 0 0" }}>CYBERDUDEBIVASH Security Platform</p>
              </div>

              <form onSubmit={handleLogin} noValidate>
                <div style={{ marginBottom: 18 }}>
                  <label style={{ display: "block", marginBottom: 6, fontSize: 11, color: "#555", letterSpacing: 0.8, textTransform: "uppercase" }}>Username</label>
                  <input
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoComplete="username"
                    required
                    style={{ width: "100%", background: "#0a0a0a", border: "1px solid #2a2a2a", color: "#e0e0e0", padding: "10px 14px", borderRadius: 6, fontSize: 14, boxSizing: "border-box", outline: "none" }}
                    onFocus={(e) => (e.target.style.borderColor = "#d32f2f44")}
                    onBlur={(e)  => (e.target.style.borderColor = "#2a2a2a")}
                  />
                </div>

                <div style={{ marginBottom: 24 }}>
                  <label style={{ display: "block", marginBottom: 6, fontSize: 11, color: "#555", letterSpacing: 0.8, textTransform: "uppercase" }}>Password</label>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="current-password"
                    required
                    style={{ width: "100%", background: "#0a0a0a", border: "1px solid #2a2a2a", color: "#e0e0e0", padding: "10px 14px", borderRadius: 6, fontSize: 14, boxSizing: "border-box", outline: "none" }}
                    onFocus={(e) => (e.target.style.borderColor = "#d32f2f44")}
                    onBlur={(e)  => (e.target.style.borderColor = "#2a2a2a")}
                  />
                </div>

                {loginError && (
                  <div style={{ background: "#1a0000", border: "1px solid #d32f2f44", borderRadius: 4, padding: "10px 14px", color: "#d32f2f", fontSize: 13, marginBottom: 20 }}>
                    ⚠ {loginError}
                  </div>
                )}

                <button
                  type="submit"
                  disabled={loginLoading}
                  style={{ width: "100%", background: loginLoading ? "#555" : "#d32f2f", color: "#fff", border: "none", padding: "12px", borderRadius: 6, cursor: loginLoading ? "not-allowed" : "pointer", fontWeight: 700, fontSize: 14, letterSpacing: 0.5, transition: "background 0.15s" }}
                >
                  {loginLoading ? "⟳ Authenticating..." : "Authenticate →"}
                </button>
              </form>

              <div style={{ marginTop: 24, paddingTop: 20, borderTop: "1px solid #1a1a1a", display: "flex", alignItems: "center", justifyContent: "center", gap: 6, fontSize: 11 }}>
                <span style={{ color: statusConfig.color }}>{statusConfig.dot}</span>
                <span style={{ color: "#555" }}>Server {statusConfig.label.toLowerCase()}</span>
                {health?.version && <span style={{ color: "#333" }}>— v{health.version}</span>}
              </div>
            </div>
          </div>
        ) : (
          /* ── Authenticated: SOC Dashboard ──────────────────────────────── */
          <ThreatDashboard />
        )}
      </main>
    </div>
  );
}
