# tests/test_mcp.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Unit Tests – MCP Engine + Core API

import pytest
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

os.environ.setdefault("DB_URL", "sqlite:///:memory:")
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-pytest")
os.environ.setdefault("ADMIN_PASSWORD", "TestPass@2026!")

from fastapi.testclient import TestClient
from app import app, create_access_token
from mcp_engine import MCPEngine
from datetime import timedelta

client = TestClient(app)


@pytest.fixture(scope="module")
def auth_headers():
    token = create_access_token(
        {"sub": "admin", "scopes": ["tasks:read", "tasks:write"]},
        expires_delta=timedelta(hours=1),
    )
    return {"Authorization": f"Bearer {token}"}


# ── API Tests ──────────────────────────────────────────────────────────────────

def test_root():
    response = client.get("/")
    assert response.status_code == 200
    assert "MCP Server" in response.json()["message"]


def test_health():
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "operational"


def test_mcp_run_missing_token():
    response = client.post("/api/v1/mcp/run", json={"tool": "soc_triage", "args": {}})
    assert response.status_code == 401
    assert "Invalid authentication credentials" in response.json()["detail"] \
        or "Not authenticated" in response.json()["detail"]


def test_mcp_run_invalid_token():
    response = client.post(
        "/api/v1/mcp/run",
        json={"tool": "soc_triage", "args": {}},
        headers={"Authorization": "Bearer invalid-garbage-token"},
    )
    assert response.status_code == 401


def test_mcp_run_valid(auth_headers):
    response = client.post(
        "/api/v1/mcp/run",
        json={"tool": "soc_triage", "args": {"target": "192.168.1.50"}},
        headers=auth_headers,
    )
    assert response.status_code == 200
    assert response.json()["status"] == "success"


# ── MCPEngine Unit Tests ───────────────────────────────────────────────────────

def test_mcp_engine_list_tools():
    mcp = MCPEngine()
    tools = mcp.list_tools()
    assert "anomaly_detection" in tools
    assert "yara_scan" in tools
    assert "threat_intel" in tools
    assert "soc_triage" in tools
    assert "pentest" in tools


def test_mcp_engine_unknown_tool():
    mcp = MCPEngine()
    with pytest.raises(ValueError, match="Unknown MCP tool"):
        mcp.execute("totally_fake_tool", {})


def test_mcp_engine_threat_intel_private_ip():
    mcp = MCPEngine()
    result = mcp.execute("threat_intel", {"indicator": "10.0.0.1", "type": "ip"})
    assert result["verdict"] == "internal"
    assert "private_ip" in result["tags"]


def test_mcp_engine_threat_intel_suspicious_domain():
    mcp = MCPEngine()
    result = mcp.execute("threat_intel", {"indicator": "evil.tk", "type": "domain"})
    assert result["verdict"] == "suspicious"


def test_mcp_engine_anomaly_empty_logs():
    mcp = MCPEngine()
    result = mcp.execute("anomaly_detection", {"logs": []})
    assert result["total_logs"] == 0
    assert result["anomaly_count"] == 0
