# tests/test_mcp.py
# © 2026 CYBERDUDEBIVASH – All Rights Reserved
# Production v2.0: Unit Tests for MCP Server – Pytest Coverage

import pytest
from fastapi.testclient import TestClient
from backend.app import app

client = TestClient(app)

def test_root():
    response = client.get("/")
    assert response.status_code == 200
    assert "CYBERDUDEBIVASH CYBER-AGENT API v2.0" in response.text

def test_deploy_agent_missing_token():
    response = client.post("/deploy-agent", json={"task_type": "soc_triage", "target": "example.com"})
    assert response.status_code == 401
    assert "Invalid authentication credentials" in response.json()["detail"]

def test_deploy_agent_invalid_token():
    response = client.post(
        "/deploy-agent",
        json={"task_type": "soc_triage", "target": "example.com"},
        headers={"Authorization": "Bearer invalid-token"}
    )
    assert response.status_code == 401