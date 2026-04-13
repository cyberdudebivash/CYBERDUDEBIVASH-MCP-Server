# backend/database.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Production Database Layer – SQLAlchemy + Redis

from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import OperationalError
from datetime import datetime, timezone
from dotenv import load_dotenv
from loguru import logger
import redis as redis_lib
import os
import time

load_dotenv()

SQLALCHEMY_DATABASE_URL = os.getenv("DB_URL", "postgresql://user:pass@db:5432/cyberagent")

# Retry logic for DB connection at startup
def create_engine_with_retry(url: str, retries: int = 5, delay: int = 3):
    for attempt in range(1, retries + 1):
        try:
            engine = create_engine(
                url,
                pool_pre_ping=True,
                pool_size=10,
                max_overflow=20,
                connect_args={"connect_timeout": 10} if "postgresql" in url else {}
            )
            # Test connection
            with engine.connect() as conn:
                conn.execute(__import__("sqlalchemy").text("SELECT 1"))
            logger.info(f"Database connected successfully (attempt {attempt})")
            return engine
        except OperationalError as e:
            logger.warning(f"DB connection attempt {attempt}/{retries} failed: {e}")
            if attempt < retries:
                time.sleep(delay)
    raise RuntimeError("Could not connect to database after multiple retries")

engine = create_engine_with_retry(SQLALCHEMY_DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


# ─── ORM Models ────────────────────────────────────────────────────────────────

class ThreatLog(Base):
    __tablename__ = "threat_logs"
    id = Column(Integer, primary_key=True, index=True)
    endpoint = Column(String(512), index=True)
    category = Column(String(128))
    risk = Column(String(64))
    details = Column(Text)
    remediation = Column(Text)
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class TaskLog(Base):
    __tablename__ = "task_logs"
    id = Column(Integer, primary_key=True, index=True)
    task_type = Column(String(128), index=True)
    target = Column(String(512))
    status = Column(String(64))
    details = Column(Text)
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


Base.metadata.create_all(bind=engine)

# ─── Redis Client ──────────────────────────────────────────────────────────────

_redis_client = None

def get_redis() -> redis_lib.Redis:
    global _redis_client
    if _redis_client is None:
        _redis_client = redis_lib.Redis(
            host=os.getenv("REDIS_HOST", "redis"),
            port=int(os.getenv("REDIS_PORT", 6379)),
            password=os.getenv("REDIS_PASS", None),
            decode_responses=True,
            socket_timeout=5,
            retry_on_timeout=True,
        )
    return _redis_client

# ─── Helper Functions ──────────────────────────────────────────────────────────

def get_db():
    """FastAPI dependency – yields a DB session and ensures cleanup."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def store_log(log_data: dict) -> int:
    logger.info(f"Storing threat log: {log_data.get('category', 'unknown')}")
    db = SessionLocal()
    try:
        log = ThreatLog(**log_data)
        db.add(log)
        db.commit()
        db.refresh(log)
        return log.id
    except Exception as e:
        db.rollback()
        logger.error(f"store_log failed: {e}")
        raise
    finally:
        db.close()


def cache_result(key: str, value: str, ttl: int = 3600):
    try:
        get_redis().setex(key, ttl, value)
        logger.info(f"Cached result for key: {key}")
    except Exception as e:
        logger.warning(f"Redis cache write failed (non-fatal): {e}")
