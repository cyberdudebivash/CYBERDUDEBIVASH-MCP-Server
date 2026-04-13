# tests/integration/test_api_endpoints.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Integration Tests – API Endpoints v2.0

import pytest
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))

os.environ.setdefault("DB_URL", "sqlite:///:memory:")
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-pytest")
os.environ.setdefault("ADMIN_PASSWORD", "TestPass@2026!")

from fastapi.testclient import TestClient
from app import app, create_access_token
from datetime import timedelta

client = TestClient(app)


@pytest.fixture(scope="module")
def valid_token():
    token = create_access_token(
        {"sub": "admin", "scopes": ["tasks:read", "tasks:write"]},
        expires_delta=timedelta(minutes=30),
    )
    return f"Bearer {token}"


def test_root():
    response = client.get("/")
    assert response.status_code == 200
    assert "MCP Server" in response.json()["message"]


def test_health():
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "operational"
    assert data["version"] == "2.0.0"


def test_token_invalid_credentials():
    response = client.post("/api/v1/token", data={"username": "bad", "password": "bad"})
    assert response.status_code == 401


def test_token_valid_credentials():
    response = client.post(
        "/api/v1/token",
        data={"username": "admin", "password": "TestPass@2026!"},
    )
    assert response.status_code == 200
    assert "access_token" in response.json()


def test_mcp_run_unauthorized():
    response = client.post("/api/v1/mcp/run", json={"tool": "soc_triage", "args": {}})
    assert response.status_code == 401


def test_mcp_run_soc_triage(valid_token):
    response = client.post(
        "/api/v1/mcp/run",
        json={"tool": "soc_triage", "args": {"target": "example.com"}},
        headers={"Authorization": valid_token},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["tool"] == "soc_triage"
    assert "execution_id" in data


def test_mcp_run_unknown_tool(valid_token):
    response = client.post(
        "/api/v1/mcp/run",
        json={"tool": "nonexistent_tool_xyz", "args": {}},
        headers={"Authorization": valid_token},
    )
    assert response.status_code == 500


def test_analyze_endpoint(valid_token):
    response = client.post(
        "/api/v1/analyze",
        json={"logs": ["normal log", "short", "another log entry", "x" * 500]},
        headers={"Authorization": valid_token},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert "anomaly_count" in data["result"]


def test_threats_endpoint(valid_token):
    response = client.post(
        "/api/v1/threats",
        json={"indicator": "192.168.1.1", "indicator_type": "ip"},
        headers={"Authorization": valid_token},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert "verdict" in data["result"]


def test_threats_suspicious_tld(valid_token):
    response = client.post(
        "/api/v1/threats",
        json={"indicator": "malicious-site.tk", "indicator_type": "domain"},
        headers={"Authorization": valid_token},
    )
    assert response.status_code == 200
    result = response.json()["result"]
    assert result["verdict"] == "suspicious"
