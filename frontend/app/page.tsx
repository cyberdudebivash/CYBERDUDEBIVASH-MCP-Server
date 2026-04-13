// frontend/app/page.tsx
// © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
// MCP Server Dashboard – Next.js App Router

"use client";

import { useEffect, useState } from "react";
import ThreatDashboard from "@/components/ThreatDashboard";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export default function Home() {
  const [authenticated, setAuthenticated] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loginError, setLoginError] = useState("");
  const [serverStatus, setServerStatus] = useState<"checking" | "up" | "down">("checking");

  useEffect(() => {
    const token = localStorage.getItem("mcp_token");
    if (token) setAuthenticated(true);
    // Health check
    fetch(`${API_URL}/api/v1/health`)
      .then((r) => setServerStatus(r.ok ? "up" : "down"))
      .catch(() => setServerStatus("down"));
  }, []);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError("");
    try {
      const body = new URLSearchParams({ username, password });
      const resp = await fetch(`${API_URL}/api/v1/token`, { method: "POST", body });
      if (!resp.ok) { setLoginError("Invalid credentials"); return; }
      const data = await resp.json();
      localStorage.setItem("mcp_token", data.access_token);
      setAuthenticated(true);
    } catch {
      setLoginError("Cannot connect to MCP server");
    }
  };

  const handleLogout = () => {
    localStorage.removeItem("mcp_token");
    setAuthenticated(false);
  };

  const statusColor = { checking: "#f57c00", up: "#388e3c", down: "#d32f2f" }[serverStatus];

  return (
    <div style={{ minHeight: "100vh", background: "#0a0a0a", color: "#e0e0e0", fontFamily: "Inter, monospace" }}>
      {/* Header */}
      <header style={{ background: "#121212", borderBottom: "1px solid #1a1a1a", padding: "16px 32px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div>
          <span style={{ color: "#d32f2f", fontWeight: 700, fontSize: 18 }}>⬡ CYBERDUDEBIVASH</span>
          <span style={{ color: "#555", marginLeft: 8 }}>MCP Server v2.0</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
          <span style={{ fontSize: 12 }}>
            Server: <span style={{ color: statusColor, fontWeight: 600 }}>{serverStatus.toUpperCase()}</span>
          </span>
          {authenticated && (
            <button onClick={handleLogout} style={{ background: "transparent", color: "#d32f2f", border: "1px solid #d32f2f", padding: "4px 12px", borderRadius: 4, cursor: "pointer", fontSize: 12 }}>
              Logout
            </button>
          )}
        </div>
      </header>

      {/* Main */}
      <main>
        {!authenticated ? (
          <div style={{ display: "flex", justifyContent: "center", alignItems: "center", minHeight: "80vh" }}>
            <div style={{ background: "#121212", border: "1px solid #1a1a1a", borderRadius: 8, padding: 40, width: 360 }}>
              <h2 style={{ color: "#d32f2f", marginTop: 0 }}>🔐 MCP Authentication</h2>
              <form onSubmit={handleLogin}>
                <div style={{ marginBottom: 16 }}>
                  <label style={{ display: "block", marginBottom: 4, fontSize: 12, color: "#757575" }}>USERNAME</label>
                  <input value={username} onChange={(e) => setUsername(e.target.value)}
                    style={{ width: "100%", background: "#0a0a0a", border: "1px solid #333", color: "#e0e0e0", padding: "8px 12px", borderRadius: 4, boxSizing: "border-box" }}
                    required autoComplete="username" />
                </div>
                <div style={{ marginBottom: 24 }}>
                  <label style={{ display: "block", marginBottom: 4, fontSize: 12, color: "#757575" }}>PASSWORD</label>
                  <input type="password" value={password} onChange={(e) => setPassword(e.target.value)}
                    style={{ width: "100%", background: "#0a0a0a", border: "1px solid #333", color: "#e0e0e0", padding: "8px 12px", borderRadius: 4, boxSizing: "border-box" }}
                    required autoComplete="current-password" />
                </div>
                {loginError && <p style={{ color: "#d32f2f", fontSize: 13, marginBottom: 16 }}>⚠ {loginError}</p>}
                <button type="submit" style={{ width: "100%", background: "#d32f2f", color: "#fff", border: "none", padding: "10px", borderRadius: 4, cursor: "pointer", fontWeight: 600 }}>
                  Authenticate
                </button>
              </form>
            </div>
          </div>
        ) : (
          <ThreatDashboard />
        )}
      </main>
    </div>
  );
}
