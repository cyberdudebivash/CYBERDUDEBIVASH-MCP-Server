# tests/integration/test_database.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Integration Tests – Database Layer (SQLite in-memory)

import pytest
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))

os.environ.setdefault("DB_URL", "sqlite:///:memory:")

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from database import Base, ThreatLog, TaskLog


# In-memory engine for test isolation
TEST_ENGINE = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
Base.metadata.create_all(bind=TEST_ENGINE)
TestSession = sessionmaker(bind=TEST_ENGINE)


@pytest.fixture(scope="function")
def db_session():
    session = TestSession()
    yield session
    session.rollback()
    session.close()


def test_create_threat_log(db_session):
    from datetime import datetime, timezone
    log = ThreatLog(
        endpoint="test-endpoint",
        category="Malware",
        risk="High",
        details="Ransomware detected",
        remediation="Isolate and reimage",
        timestamp=datetime.now(timezone.utc),
    )
    db_session.add(log)
    db_session.commit()
    db_session.refresh(log)

    assert log.id is not None
    assert log.risk == "High"
    assert log.category == "Malware"


def test_query_threat_log(db_session):
    from datetime import datetime, timezone
    log = ThreatLog(
        endpoint="query-test",
        category="Phishing",
        risk="Medium",
        details="Phishing email detected",
        remediation="Block sender domain",
        timestamp=datetime.now(timezone.utc),
    )
    db_session.add(log)
    db_session.commit()

    retrieved = db_session.query(ThreatLog).filter_by(endpoint="query-test").first()
    assert retrieved is not None
    assert retrieved.category == "Phishing"


def test_create_task_log(db_session):
    from datetime import datetime, timezone
    task = TaskLog(
        task_type="soc_triage",
        target="example.com",
        status="completed",
        details="Triage completed",
        timestamp=datetime.now(timezone.utc),
    )
    db_session.add(task)
    db_session.commit()
    db_session.refresh(task)

    assert task.id is not None
    assert task.task_type == "soc_triage"
    assert task.status == "completed"
