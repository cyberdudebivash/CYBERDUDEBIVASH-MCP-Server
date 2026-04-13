# tests/integration/test_api_endpoints.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Integration Tests – API Endpoints v4.0

import pytest, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))
os.environ.setdefault("DB_URL",          "sqlite:///:memory:")
os.environ.setdefault("SECRET_KEY",      "test-secret-key-for-pytest-2026")
os.environ.setdefault("ADMIN_PASSWORD",  "TestPass@2026!")
os.environ.setdefault("ANALYST_PASSWORD","Analyst@2026!")
os.environ.setdefault("REDIS_HOST",      "localhost")

from fastapi.testclient import TestClient
from app import app, create_access_token
from datetime import timedelta

client = TestClient(app)


@pytest.fixture(scope="module")
def valid_token():
    token = create_access_token(
        {"sub": "admin", "role": "admin",
         "scopes": ["tasks:read", "tasks:write", "admin:read", "admin:write", "ai:analyze"]},
        expires_delta=timedelta(minutes=60),
    )
    return f"Bearer {token}"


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
    assert "tools_available" in data


def test_404_unknown_path():
    resp = client.get("/api/v1/this_path_does_not_exist")
    assert resp.status_code == 404


def test_token_invalid_credentials():
    resp = client.post("/api/v1/token", data={"username": "bad", "password": "bad"})
    assert resp.status_code == 401


def test_token_valid_credentials():
    resp = client.post("/api/v1/token", data={"username": "admin", "password": "TestPass@2026!"})
    assert resp.status_code == 200
    assert "access_token" in resp.json()


def test_mcp_run_unauthorized():
    resp = client.post("/api/v1/mcp/run", json={"tool": "soc_triage", "args": {}})
    assert resp.status_code == 401


def test_mcp_run_soc_triage(valid_token):
    resp = client.post(
        "/api/v1/mcp/run",
        json={"tool": "soc_triage", "args": {"target": "example.com"}},
        headers={"Authorization": valid_token},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert data["tool"] == "soc_triage"
    assert "execution_id" in data
    assert "duration_ms" in data


def test_mcp_run_unknown_tool(valid_token):
    resp = client.post(
        "/api/v1/mcp/run",
        json={"tool": "nonexistent_xyz_tool", "args": {}},
        headers={"Authorization": valid_token},
    )
    assert resp.status_code == 400


def test_analyze_endpoint(valid_token):
    resp = client.post(
        "/api/v1/analyze",
        json={"logs": ["entry1", "entry2", "x" * 500]},
        headers={"Authorization": valid_token},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert "result" in data


def test_threats_endpoint(valid_token):
    resp = client.post(
        "/api/v1/threats",
        json={"indicator": "192.168.1.1", "indicator_type": "ip"},
        headers={"Authorization": valid_token},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    result = data["result"]
    assert "verdict" in result


def test_yara_endpoint(valid_token):
    resp = client.post(
        "/api/v1/yara",
        json={"file_path": "/nonexistent_test_file.bin", "rules_path": "rules/default.yar"},
        headers={"Authorization": valid_token},
    )
    assert resp.status_code == 200


def test_ioc_extract(valid_token):
    resp = client.post(
        "/api/v1/ioc/extract",
        json={"text": "Attacker IP 10.0.0.1 used domain evil.example.tk"},
        headers={"Authorization": valid_token},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"


def test_ai_tool_suggest(valid_token):
    resp = client.post(
        "/api/v1/ai/tool-suggest",
        json={"message": "I need to scan a malware file", "context": {}},
        headers={"Authorization": valid_token},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "best_tool" in data
    assert data["best_tool"] in ["yara_scan", "file_forensics", "anomaly_detection"]


def test_ai_analyze(valid_token):
    resp = client.post(
        "/api/v1/ai/analyze",
        json={"message": "check threat intel for domain evil.tk", "context": {}},
        headers={"Authorization": valid_token},
    )
    assert resp.status_code == 200
    data = resp.json()
    required_keys = ["tool_selected", "risk_level", "summary", "recommended_actions", "technical_output"]
    for k in required_keys:
        assert k in data, f"Missing key: {k}"


def test_ai_workflow_full_triage(valid_token):
    resp = client.post(
        "/api/v1/ai/workflow",
        json={"workflow_type": "full_triage", "target": "suspicious.example.com", "params": {}},
        headers={"Authorization": valid_token},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["workflow"] == "full_triage"
    assert len(data["steps"]) >= 3
    assert "overall_risk" in data
    assert "recommended_actions" in data


def test_reports(valid_token):
    resp = client.get("/api/v1/reports?limit=10", headers={"Authorization": valid_token})
    assert resp.status_code == 200
    data = resp.json()
    assert "total" in data
    assert "results" in data


def test_tools_list(valid_token):
    resp = client.get("/api/v1/tools", headers={"Authorization": valid_token})
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] >= 12
