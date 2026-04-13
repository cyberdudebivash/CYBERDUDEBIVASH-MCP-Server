# backend/database.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Enterprise Database Layer v3.0 – Full Audit Trail + Multi-Model + Redis

from sqlalchemy import (
    create_engine, Column, Integer, String, Text, DateTime,
    Boolean, Float, JSON, Index, ForeignKey, event
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import QueuePool
from datetime import datetime, timezone
from dotenv import load_dotenv
from loguru import logger
import redis as redis_lib
import os, time, json

load_dotenv()

SQLALCHEMY_DATABASE_URL = os.getenv("DB_URL", "postgresql://user:pass@db:5432/cyberagent")

# ─── Engine with Retry + Pool ─────────────────────────────────────────────────
def create_engine_with_retry(url: str, retries: int = 7, delay: int = 3):
    for attempt in range(1, retries + 1):
        try:
            kwargs = dict(
                poolclass=QueuePool,
                pool_pre_ping=True,
                pool_size=20,
                max_overflow=40,
                pool_timeout=30,
                pool_recycle=1800,
            )
            if "postgresql" in url:
                kwargs["connect_args"] = {"connect_timeout": 10, "application_name": "cyberdudebivash-mcp"}
            elif "sqlite" in url:
                kwargs["connect_args"] = {"check_same_thread": False}
                del kwargs["poolclass"], kwargs["pool_size"], kwargs["max_overflow"]
                del kwargs["pool_timeout"], kwargs["pool_recycle"]
            eng = create_engine(url, **kwargs)
            with eng.connect() as conn:
                conn.execute(__import__("sqlalchemy").text("SELECT 1"))
            logger.info(f"✅ Database connected (attempt {attempt}) | url={url.split('@')[-1]}")
            return eng
        except OperationalError as e:
            logger.warning(f"⚠ DB attempt {attempt}/{retries}: {str(e)[:120]}")
            if attempt < retries:
                time.sleep(delay * attempt)
    raise RuntimeError("❌ Database connection failed after all retries")

engine        = create_engine_with_retry(SQLALCHEMY_DATABASE_URL)
SessionLocal  = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base          = declarative_base()

# ─── ORM Models ───────────────────────────────────────────────────────────────

class ThreatLog(Base):
    __tablename__ = "threat_logs"
    id          = Column(Integer, primary_key=True, index=True)
    endpoint    = Column(String(512), index=True)
    source_ip   = Column(String(64), index=True)
    category    = Column(String(128), index=True)
    risk        = Column(String(64), index=True)
    risk_score  = Column(Float, default=0.0)
    details     = Column(Text)
    remediation = Column(Text)
    ioc_data    = Column(JSON, default=dict)
    resolved    = Column(Boolean, default=False)
    false_positive = Column(Boolean, default=False)
    analyst_notes  = Column(Text)
    timestamp   = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    __table_args__ = (Index("ix_threat_risk_ts", "risk", "timestamp"),)


class TaskLog(Base):
    __tablename__ = "task_logs"
    id          = Column(Integer, primary_key=True, index=True)
    task_id     = Column(String(64), unique=True, index=True)
    task_type   = Column(String(128), index=True)
    target      = Column(String(512))
    status      = Column(String(64), index=True)
    priority    = Column(String(32), default="normal")
    details     = Column(Text)
    result_data = Column(JSON, default=dict)
    duration_ms = Column(Integer)
    triggered_by = Column(String(128))
    timestamp   = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class MCPExecutionLog(Base):
    __tablename__ = "mcp_execution_logs"
    id           = Column(Integer, primary_key=True, index=True)
    execution_id = Column(String(64), unique=True, index=True)
    tool_name    = Column(String(128), index=True)
    user         = Column(String(128), index=True)
    args_hash    = Column(String(64))
    status       = Column(String(32), default="success")
    duration_ms  = Column(Integer)
    result_summary = Column(Text)
    source_ip    = Column(String(64))
    timestamp    = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class UserSession(Base):
    __tablename__ = "user_sessions"
    id         = Column(Integer, primary_key=True, index=True)
    username   = Column(String(128), index=True)
    session_id = Column(String(128), unique=True, index=True)
    source_ip  = Column(String(64))
    user_agent = Column(String(512))
    is_active  = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime(timezone=True))
    last_seen  = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class AlertRule(Base):
    __tablename__ = "alert_rules"
    id          = Column(Integer, primary_key=True, index=True)
    name        = Column(String(256), unique=True)
    description = Column(Text)
    condition   = Column(JSON)
    severity    = Column(String(32), default="medium")
    enabled     = Column(Boolean, default=True)
    webhook_url = Column(String(512))
    created_at  = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class IOCEntry(Base):
    __tablename__ = "ioc_entries"
    id           = Column(Integer, primary_key=True, index=True)
    indicator    = Column(String(512), index=True)
    ioc_type     = Column(String(64), index=True)
    threat_class = Column(String(128))
    confidence   = Column(Float, default=0.5)
    source       = Column(String(128))
    tags         = Column(JSON, default=list)
    active       = Column(Boolean, default=True)
    first_seen   = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_seen    = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expiry       = Column(DateTime(timezone=True))
    __table_args__ = (Index("ix_ioc_type_indicator", "ioc_type", "indicator"),)


Base.metadata.create_all(bind=engine)
logger.info("📦 All database tables created/verified")

# ─── Redis Client (Singleton + Connection Pool) ────────────────────────────────
_redis_client = None

def get_redis() -> redis_lib.Redis:
    global _redis_client
    if _redis_client is None:
        _redis_client = redis_lib.Redis(
            host=os.getenv("REDIS_HOST", "redis"),
            port=int(os.getenv("REDIS_PORT", 6379)),
            password=os.getenv("REDIS_PASS") or None,
            db=0,
            decode_responses=True,
            socket_timeout=5,
            socket_connect_timeout=5,
            retry_on_timeout=True,
            health_check_interval=30,
            max_connections=50,
        )
    return _redis_client

# ─── DB Session Dependency ────────────────────────────────────────────────────
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ─── CRUD Helpers ────────────────────────────────────────────────────────────
def store_threat_log(data: dict) -> int:
    db = SessionLocal()
    try:
        log = ThreatLog(**data)
        db.add(log)
        db.commit()
        db.refresh(log)
        logger.info(f"🔴 Threat log stored | id={log.id} risk={data.get('risk')}")
        return log.id
    except Exception as e:
        db.rollback()
        logger.error(f"store_threat_log failed: {e}")
        raise
    finally:
        db.close()

store_log = store_threat_log  # backward compat alias

def store_execution_log(exec_id: str, tool: str, user: str, status: str,
                        duration_ms: int, summary: str, source_ip: str = ""):
    db = SessionLocal()
    try:
        log = MCPExecutionLog(
            execution_id=exec_id, tool_name=tool, user=user,
            status=status, duration_ms=duration_ms,
            result_summary=summary, source_ip=source_ip,
        )
        db.add(log)
        db.commit()
    except Exception as e:
        db.rollback()
        logger.warning(f"store_execution_log failed (non-fatal): {e}")
    finally:
        db.close()

def lookup_ioc(indicator: str, ioc_type: str) -> dict:
    db = SessionLocal()
    try:
        entry = db.query(IOCEntry).filter_by(indicator=indicator, ioc_type=ioc_type, active=True).first()
        if entry:
            return {"hit": True, "threat_class": entry.threat_class, "confidence": entry.confidence,
                    "source": entry.source, "tags": entry.tags}
        return {"hit": False}
    finally:
        db.close()

def cache_result(key: str, value: str, ttl: int = 3600):
    try:
        get_redis().setex(f"mcp:cache:{key}", ttl, value)
    except Exception as e:
        logger.warning(f"Redis cache write failed (non-fatal): {e}")

def get_cached(key: str):
    try:
        return get_redis().get(f"mcp:cache:{key}")
    except Exception:
        return None

def incr_metric(metric: str, amount: int = 1):
    try:
        get_redis().incrby(f"mcp:metrics:{metric}", amount)
        get_redis().expire(f"mcp:metrics:{metric}", 86400)
    except Exception:
        pass

def get_metrics() -> dict:
    try:
        r = get_redis()
        keys = r.keys("mcp:metrics:*")
        return {k.replace("mcp:metrics:", ""): int(r.get(k) or 0) for k in keys}
    except Exception:
        return {}
