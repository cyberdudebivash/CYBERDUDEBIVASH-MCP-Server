# tests/test_mcp.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Unit Tests – MCP Engine v4.0 + Core API

import pytest
import sys, os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

os.environ.setdefault("DB_URL",          "sqlite:///:memory:")
os.environ.setdefault("SECRET_KEY",      "test-secret-key-for-pytest-2026")
os.environ.setdefault("ADMIN_PASSWORD",  "TestPass@2026!")
os.environ.setdefault("ANALYST_PASSWORD","Analyst@2026!")
os.environ.setdefault("REDIS_HOST",      "localhost")

from fastapi.testclient import TestClient
from app import app, create_access_token
from mcp_engine import MCPEngine
from datetime import timedelta

client = TestClient(app)


@pytest.fixture(scope="module")
def auth_headers():
    token = create_access_token(
        {"sub": "admin", "role": "admin", "scopes": ["tasks:read", "tasks:write", "admin:read", "admin:write", "ai:analyze"]},
        expires_delta=timedelta(hours=1),
    )
    return {"Authorization": f"Bearer {token}"}


# ── System Endpoints ────────────────────────────────────────────────────────────

def test_root():
    resp = client.get("/")
    assert resp.status_code == 200
    data = resp.json()
    assert "service" in data
    assert "MCP Server" in data["service"]


def test_health():
    resp = client.get("/api/v1/health")
    assert resp.status_code in (200, 207)
    data = resp.json()
    assert data["status"] in ("operational", "degraded")
    assert data["version"] == "4.0.0"


def test_health_has_checks():
    resp = client.get("/api/v1/health")
    data = resp.json()
    assert "checks" in data
    assert "api" in data["checks"]


# ── Auth Endpoints ─────────────────────────────────────────────────────────────

def test_token_invalid_credentials():
    resp = client.post("/api/v1/token", data={"username": "nobody", "password": "wrong"})
    assert resp.status_code == 401


def test_token_valid_credentials():
    resp = client.post("/api/v1/token", data={"username": "admin", "password": "TestPass@2026!"})
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"


def test_me_endpoint(auth_headers):
    resp = client.get("/api/v1/me", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["username"] == "admin"
    assert data["role"] == "admin"


# ── MCP Run Endpoint ──────────────────────────────────────────────────────────

def test_mcp_run_missing_token():
    resp = client.post("/api/v1/mcp/run", json={"tool": "soc_triage", "args": {}})
    assert resp.status_code == 401


def test_mcp_run_invalid_token():
    resp = client.post(
        "/api/v1/mcp/run",
        json={"tool": "soc_triage", "args": {}},
        headers={"Authorization": "Bearer totally-invalid-garbage-token"},
    )
    assert resp.status_code == 401


def test_mcp_run_valid(auth_headers):
    resp = client.post(
        "/api/v1/mcp/run",
        json={"tool": "soc_triage", "args": {"target": "192.168.1.50"}},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert data["tool"] == "soc_triage"
    assert "execution_id" in data
    assert "result" in data


def test_mcp_run_unknown_tool(auth_headers):
    resp = client.post(
        "/api/v1/mcp/run",
        json={"tool": "totally_nonexistent_tool_xyz", "args": {}},
        headers=auth_headers,
    )
    assert resp.status_code == 400


def test_mcp_run_threat_intel(auth_headers):
    resp = client.post(
        "/api/v1/mcp/run",
        json={"tool": "threat_intel", "args": {"indicator": "8.8.8.8", "type": "ip"}},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"


def test_mcp_run_anomaly(auth_headers):
    resp = client.post(
        "/api/v1/mcp/run",
        json={"tool": "anomaly_detection", "args": {"logs": ["normal log", "x" * 200, "another log"]}},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert "total_logs" in data["result"]


# ── Analysis Endpoints ────────────────────────────────────────────────────────

def test_analyze_endpoint(auth_headers):
    resp = client.post(
        "/api/v1/analyze",
        json={"logs": ["login failed", "login failed", "x" * 500]},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"


def test_threats_endpoint(auth_headers):
    resp = client.post(
        "/api/v1/threats",
        json={"indicator": "10.0.0.1", "indicator_type": "ip"},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert "result" in data


def test_yara_endpoint_missing_file(auth_headers):
    resp = client.post(
        "/api/v1/yara",
        json={"file_path": "/nonexistent/file.exe", "rules_path": "rules/default.yar"},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "error" in data.get("result", {})


# ── AI Security Hub Endpoints ──────────────────────────────────────────────────

def test_ai_tool_suggest(auth_headers):
    resp = client.post(
        "/api/v1/ai/tool-suggest",
        json={"message": "analyze this malware sample", "context": {}},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "best_tool" in data
    assert "top_suggestions" in data


def test_ai_analyze_endpoint(auth_headers):
    resp = client.post(
        "/api/v1/ai/analyze",
        json={"message": "check threat intel for 8.8.8.8", "context": {}},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "tool_selected" in data
    assert "risk_level" in data
    assert "summary" in data
    assert "recommended_actions" in data


def test_ai_chat_execute(auth_headers):
    resp = client.post(
        "/api/v1/ai/chat-execute",
        json={"message": "scan for anomalies in the logs", "context": {"logs": ["failed login", "x" * 100]}},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "tool_executed" in data
    assert "summary" in data


def test_ai_workflow_ioc_hunt(auth_headers):
    resp = client.post(
        "/api/v1/ai/workflow",
        json={"workflow_type": "ioc_hunt", "target": "192.168.1.100", "params": {}},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "workflow" in data
    assert data["workflow"] == "ioc_hunt"
    assert "steps" in data
    assert len(data["steps"]) > 0
    assert "overall_risk" in data


def test_ai_workflow_invalid(auth_headers):
    resp = client.post(
        "/api/v1/ai/workflow",
        json={"workflow_type": "nonexistent_workflow", "target": "test", "params": {}},
        headers=auth_headers,
    )
    assert resp.status_code == 400


# ── MCPEngine Unit Tests ───────────────────────────────────────────────────────

def test_mcp_engine_list_tools():
    mcp   = MCPEngine()
    tools = mcp.list_tools()
    required = ["anomaly_detection", "yara_scan", "threat_intel", "soc_triage",
                "pentest", "log_correlation", "lateral_movement", "risk_score",
                "ioc_extract", "file_forensics", "network_recon", "vulnerability_score"]
    for tool in required:
        assert tool in tools, f"Missing tool: {tool}"


def test_mcp_engine_unknown_tool_raises():
    mcp = MCPEngine()
    with pytest.raises(ValueError, match="Unknown tool"):
        mcp.execute("totally_fake_tool_xyzabc", {})


def test_mcp_engine_threat_intel_private_ip():
    mcp    = MCPEngine()
    result = mcp.execute("threat_intel", {"indicator": "10.0.0.1", "type": "ip"})
    assert result["verdict"] == "internal"
    assert "private_ip" in result["tags"]


def test_mcp_engine_threat_intel_suspicious_domain():
    mcp    = MCPEngine()
    result = mcp.execute("threat_intel", {"indicator": "evil.tk", "type": "domain"})
    assert result["verdict"] in ("suspicious", "malicious")


def test_mcp_engine_anomaly_empty_logs():
    mcp    = MCPEngine()
    result = mcp.execute("anomaly_detection", {"logs": []})
    assert result["total_logs"] == 0
    assert result["anomaly_count"] == 0


def test_mcp_engine_anomaly_with_logs():
    mcp  = MCPEngine()
    logs = ["normal entry", "x" * 50, "y" * 100, "normal", "z" * 800]
    res  = mcp.execute("anomaly_detection", {"logs": logs})
    assert res["total_logs"] == 5
    assert isinstance(res["anomaly_indices"], list)


def test_mcp_engine_soc_triage():
    mcp = MCPEngine()
    res = mcp.execute("soc_triage", {"target": "10.0.0.5"})
    assert "recommended_actions" in res or "triage_status" in res
    assert "target" in res


def test_mcp_engine_risk_score():
    mcp = MCPEngine()
    res = mcp.execute("risk_score", {
        "asset": "webserver-01", "open_ports": [80, 443, 22],
        "vulnerabilities": ["CVE-2024-1234"], "exposure": "internet",
        "last_patched_days": 30, "critical_data": False,
    })
    assert "risk_score" in res
    assert 0 <= res["risk_score"] <= 100


def test_mcp_engine_ioc_extract():
    mcp = MCPEngine()
    res = mcp.execute("ioc_extract", {"text": "attacker used IP 1.2.3.4 and domain evil.tk"})
    assert "total_iocs" in res
    assert isinstance(res["total_iocs"], int)


def test_mcp_engine_stats():
    mcp   = MCPEngine()
    mcp.execute("soc_triage", {"target": "test"})
    stats = mcp.stats()
    assert "total_executions" in stats
    assert stats["total_executions"] >= 1


# ── Reports Endpoint ──────────────────────────────────────────────────────────

def test_reports_unauthorized():
    resp = client.get("/api/v1/reports")
    assert resp.status_code == 401


def test_reports_authorized(auth_headers):
    resp = client.get("/api/v1/reports", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "total" in data
    assert "results" in data


# ── Tools List ────────────────────────────────────────────────────────────────

def test_tools_list(auth_headers):
    resp = client.get("/api/v1/tools", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "tools" in data
    assert data["total"] >= 12
