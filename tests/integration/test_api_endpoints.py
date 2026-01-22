# tests/integration/test_api_endpoints.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Integration Tests for CYBER-AGENT API – Zero-Trust Endpoints

import pytest
from fastapi.testclient import TestClient
from backend.app import app, verify_token, SECRET_KEY, ALGORITHM
from jwt import encode
from datetime import datetime, timedelta

client = TestClient(app)

@pytest.fixture
def valid_token():
    access_token_expires = timedelta(minutes=30)
    access_token = encode(
        {"sub": "admin", "exp": datetime.utcnow() + access_token_expires},
        SECRET_KEY, algorithm=ALGORITHM
    )
    return f"Bearer {access_token}"

def test_root():
    response = client.get("/")
    assert response.status_code == 200
    assert "CYBERDUDEBIVASH CYBER-AGENT API v2.0" in response.text

def test_deploy_agent_unauthorized():
    response = client.post(
        "/deploy-agent",
        json={"task_type": "soc_triage", "target": "example.com"}
    )
    assert response.status_code == 401
    assert "Invalid authentication credentials" in response.json()["detail"]

def test_deploy_agent_valid(valid_token):
    response = client.post(
        "/deploy-agent",
        json={"task_type": "soc_triage", "target": "example.com"},
        headers={"Authorization": valid_token}
    )
    assert response.status_code == 200
    assert "job_id" in response.json()
    assert response.json()["status"] == "Agent deployed"

def test_get_reports_unauthorized():
    response = client.get("/reports")
    assert response.status_code == 401

def test_get_reports_valid(valid_token):
    response = client.get("/reports", headers={"Authorization": valid_token})
    assert response.status_code == 200
    assert isinstance(response.json(), list)  # Should return list of logs