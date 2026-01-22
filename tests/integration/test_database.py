# tests/integration/test_database.py
# © 2026 CYBERDUDEBIVASH – All Rights Reserved
# Integration Tests for Database – ThreatLog CRUD

import pytest
from sqlalchemy.orm import Session
from backend.database import SessionLocal, ThreatLog, store_log

@pytest.fixture(scope="function")
def db_session():
    db = SessionLocal()
    yield db
    db.rollback()
    db.close()

def test_store_log(db_session: Session):
    log_data = {
        "endpoint": "test-endpoint",
        "category": "TestCategory",
        "risk": "High",
        "details": "Test details",
        "remediation": "Test remediation",
        "timestamp": "2026-01-21 12:00:00"
    }
    log_id = store_log(log_data)
    assert log_id is not None

    retrieved = db_session.query(ThreatLog).filter(ThreatLog.id == log_id).first()
    assert retrieved is not None
    assert retrieved.endpoint == "test-endpoint"
    assert retrieved.risk == "High"