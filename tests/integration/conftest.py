# tests/integration/conftest.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Shared pytest fixtures – uses SQLite in-memory for isolated testing

import pytest
import os
import sys

# Ensure backend is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))

# Point to SQLite in-memory BEFORE importing app
os.environ["DB_URL"] = "sqlite:///:memory:"
os.environ["SECRET_KEY"] = "test-secret-key-for-pytest"
os.environ["ADMIN_PASSWORD"] = "TestPass@2026!"
os.environ["MCP_API_KEY"] = "test-api-key"

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from database import Base, SessionLocal, engine as prod_engine

# Override engine with SQLite in-memory for tests
TEST_ENGINE = create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False}
)

# SQLite: enable foreign keys
@event.listens_for(TEST_ENGINE, "connect")
def set_sqlite_pragma(conn, record):
    cursor = conn.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=TEST_ENGINE)
Base.metadata.create_all(bind=TEST_ENGINE)


@pytest.fixture(scope="session")
def anyio_backend():
    return "asyncio"


@pytest.fixture(scope="function")
def db_session():
    """Provide a transactional DB session that rolls back after each test."""
    connection = TEST_ENGINE.connect()
    transaction = connection.begin()
    session = TestSessionLocal(bind=connection)
    yield session
    session.close()
    transaction.rollback()
    connection.close()
