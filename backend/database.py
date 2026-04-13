# backend/database.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Enterprise Database Layer v4.0 – Multi-Tenant, API Key Monetization, Billing, Audit

from sqlalchemy import (
    create_engine, Column, Integer, String, Text, DateTime,
    Boolean, Float, JSON, Index, ForeignKey, BigInteger, event
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import QueuePool, StaticPool
from datetime import datetime, timezone
from dotenv import load_dotenv
from loguru import logger
import redis as redis_lib
import hashlib, secrets, os, time, json

load_dotenv()

SQLALCHEMY_DATABASE_URL = os.getenv("DB_URL", "sqlite:///./mcp_dev.db")

# ─── Engine with Retry + Pool ─────────────────────────────────────────────────
def create_engine_with_retry(url: str, retries: int = 7, delay: int = 3):
    for attempt in range(1, retries + 1):
        try:
            kwargs: dict = {}
            if "postgresql" in url:
                kwargs = dict(
                    poolclass=QueuePool,
                    pool_pre_ping=True,
                    pool_size=20,
                    max_overflow=40,
                    pool_timeout=30,
                    pool_recycle=1800,
                    connect_args={"connect_timeout": 10, "application_name": "cyberdudebivash-mcp"},
                )
            elif "sqlite" in url:
                if ":memory:" in url:
                    # In-memory SQLite: share a single connection across all sessions
                    kwargs = dict(
                        connect_args={"check_same_thread": False},
                        poolclass=StaticPool,
                    )
                else:
                    kwargs = dict(connect_args={"check_same_thread": False})
            eng = create_engine(url, **kwargs)
            with eng.connect() as conn:
                conn.execute(__import__("sqlalchemy").text("SELECT 1"))
            logger.info(f"✅ Database connected (attempt {attempt}) | db={url.split('@')[-1] if '@' in url else url}")
            return eng
        except OperationalError as e:
            logger.warning(f"⚠ DB attempt {attempt}/{retries}: {str(e)[:120]}")
            if attempt < retries:
                time.sleep(delay * attempt)
    raise RuntimeError("❌ Database connection failed after all retries")


engine       = create_engine_with_retry(SQLALCHEMY_DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base         = declarative_base()

# ═══════════════════════════════════════════════════════════════════════════════
# ORM MODELS
# ═══════════════════════════════════════════════════════════════════════════════

# ─── Multi-Tenant Model ───────────────────────────────────────────────────────
class Tenant(Base):
    __tablename__ = "tenants"
    id           = Column(Integer, primary_key=True, index=True)
    tenant_id    = Column(String(64),  unique=True, index=True, nullable=False)
    name         = Column(String(256), index=True, nullable=False)
    plan         = Column(String(32),  default="free", index=True)   # free|starter|pro|enterprise
    active       = Column(Boolean, default=True)
    contact_email= Column(String(256))
    rate_limit   = Column(Integer, default=100)          # req/min
    max_api_keys = Column(Integer, default=3)
    monthly_quota= Column(BigInteger, default=10000)     # total API calls/month
    created_at   = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at   = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    api_keys = relationship("APIKeyRecord", back_populates="tenant", cascade="all, delete-orphan")


# ─── API Key Monetization Model ───────────────────────────────────────────────
class APIKeyRecord(Base):
    __tablename__ = "api_keys"
    id           = Column(Integer, primary_key=True, index=True)
    key_prefix   = Column(String(12), unique=True, index=True, nullable=False)   # e.g. "cbdb_XXXX"
    key_hash     = Column(String(128), unique=True, nullable=False)              # sha256
    tenant_id    = Column(String(64), ForeignKey("tenants.tenant_id"), index=True, nullable=False)
    label        = Column(String(128))
    tier         = Column(String(32), default="free")   # free|starter|pro|enterprise
    scopes       = Column(JSON, default=list)           # ["mcp:run","yara:scan",...]
    usage_count  = Column(BigInteger, default=0)
    monthly_usage= Column(BigInteger, default=0)
    rate_limit   = Column(Integer, default=60)          # req/min
    active       = Column(Boolean, default=True)
    expires_at   = Column(DateTime(timezone=True))
    last_used_at = Column(DateTime(timezone=True))
    created_at   = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    tenant = relationship("Tenant", back_populates="api_keys")
    __table_args__ = (Index("ix_apikey_tenant_tier", "tenant_id", "tier"),)


# ─── Usage Record (Billing) ───────────────────────────────────────────────────
class UsageRecord(Base):
    __tablename__ = "usage_records"
    id           = Column(Integer, primary_key=True, index=True)
    key_prefix   = Column(String(12), index=True)
    tenant_id    = Column(String(64), index=True)
    endpoint     = Column(String(256), index=True)
    tool         = Column(String(128), index=True)
    status_code  = Column(Integer)
    duration_ms  = Column(Integer)
    ip_address   = Column(String(64))
    timestamp    = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    __table_args__ = (Index("ix_usage_tenant_ts", "tenant_id", "timestamp"),)


# ─── Threat Log ───────────────────────────────────────────────────────────────
class ThreatLog(Base):
    __tablename__ = "threat_logs"
    id             = Column(Integer, primary_key=True, index=True)
    tenant_id      = Column(String(64), index=True)
    endpoint       = Column(String(512), index=True)
    source_ip      = Column(String(64),  index=True)
    category       = Column(String(128), index=True)
    risk           = Column(String(64),  index=True)
    risk_score     = Column(Float, default=0.0)
    details        = Column(Text)
    remediation    = Column(Text)
    ioc_data       = Column(JSON, default=dict)
    resolved       = Column(Boolean, default=False)
    false_positive = Column(Boolean, default=False)
    analyst_notes  = Column(Text)
    timestamp      = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    __table_args__ = (Index("ix_threat_risk_ts", "risk", "timestamp"),)


# ─── Task Log ─────────────────────────────────────────────────────────────────
class TaskLog(Base):
    __tablename__ = "task_logs"
    id           = Column(Integer, primary_key=True, index=True)
    tenant_id    = Column(String(64), index=True)
    task_id      = Column(String(64), unique=True, index=True)
    task_type    = Column(String(128), index=True)
    target       = Column(String(512))
    status       = Column(String(64), index=True)
    priority     = Column(String(32), default="normal")
    details      = Column(Text)
    result_data  = Column(JSON, default=dict)
    duration_ms  = Column(Integer)
    triggered_by = Column(String(128))
    timestamp    = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


# ─── MCP Execution Audit Log ──────────────────────────────────────────────────
class MCPExecutionLog(Base):
    __tablename__ = "mcp_execution_logs"
    id             = Column(Integer, primary_key=True, index=True)
    execution_id   = Column(String(64), unique=True, index=True)
    tenant_id      = Column(String(64), index=True)
    tool_name      = Column(String(128), index=True)
    user           = Column(String(128), index=True)
    args_hash      = Column(String(64))
    status         = Column(String(32), default="success")
    duration_ms    = Column(Integer)
    result_summary = Column(Text)
    source_ip      = Column(String(64))
    timestamp      = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


# ─── User Session ─────────────────────────────────────────────────────────────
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


# ─── Alert Rules ──────────────────────────────────────────────────────────────
class AlertRule(Base):
    __tablename__ = "alert_rules"
    id          = Column(Integer, primary_key=True, index=True)
    tenant_id   = Column(String(64), index=True)
    name        = Column(String(256), unique=True)
    description = Column(Text)
    condition   = Column(JSON)
    severity    = Column(String(32), default="medium")
    enabled     = Column(Boolean, default=True)
    webhook_url = Column(String(512))
    created_at  = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


# ─── IOC Database ─────────────────────────────────────────────────────────────
class IOCEntry(Base):
    __tablename__ = "ioc_entries"
    id           = Column(Integer, primary_key=True, index=True)
    tenant_id    = Column(String(64), index=True)
    indicator    = Column(String(512), index=True)
    ioc_type     = Column(String(64),  index=True)
    threat_class = Column(String(128))
    confidence   = Column(Float, default=0.5)
    source       = Column(String(128))
    tags         = Column(JSON, default=list)
    active       = Column(Boolean, default=True)
    first_seen   = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_seen    = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expiry       = Column(DateTime(timezone=True))
    __table_args__ = (Index("ix_ioc_type_indicator", "ioc_type", "indicator"),)


# ─── Create Tables ────────────────────────────────────────────────────────────
try:
    Base.metadata.create_all(bind=engine)
    logger.info("📦 All database tables created/verified")
except Exception as e:
    logger.error(f"❌ Table creation failed: {e}")
    raise

# ═══════════════════════════════════════════════════════════════════════════════
# REDIS CLIENT (Singleton + Connection Pool)
# ═══════════════════════════════════════════════════════════════════════════════
_redis_client = None

def get_redis() -> redis_lib.Redis:
    global _redis_client
    if _redis_client is None:
        _redis_client = redis_lib.Redis(
            host=os.getenv("REDIS_HOST", "localhost"),
            port=int(os.getenv("REDIS_PORT", 6379)),
            password=os.getenv("REDIS_PASS") or None,
            db=0,
            decode_responses=True,
            socket_timeout=1,
            socket_connect_timeout=1,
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

# ═══════════════════════════════════════════════════════════════════════════════
# API KEY UTILITIES
# ═══════════════════════════════════════════════════════════════════════════════

TIER_RATE_LIMITS = {
    "free":       60,
    "starter":    200,
    "pro":        500,
    "enterprise": 2000,
}

TIER_MONTHLY_QUOTAS = {
    "free":       10_000,
    "starter":    100_000,
    "pro":        1_000_000,
    "enterprise": 10_000_000,
}

TIER_SCOPES = {
    "free":       ["mcp:run", "analyze:read", "threats:read"],
    "starter":    ["mcp:run", "analyze:read", "threats:read", "yara:scan", "ioc:read"],
    "pro":        ["mcp:run", "analyze:read", "threats:read", "yara:scan", "ioc:read", "ioc:write", "tasks:write", "ai:analyze"],
    "enterprise": ["mcp:run", "analyze:read", "threats:read", "yara:scan", "ioc:read", "ioc:write", "tasks:write", "ai:analyze", "ai:workflow", "admin:read"],
}


def generate_api_key(tier: str = "free") -> tuple[str, str, str]:
    """Generate (raw_key, key_prefix, key_hash). Store only prefix + hash."""
    raw       = f"cbdb_{secrets.token_urlsafe(32)}"
    prefix    = raw[:12]
    key_hash  = hashlib.sha256(raw.encode()).hexdigest()
    return raw, prefix, key_hash


def hash_api_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def validate_api_key_db(raw_key: str, db) -> APIKeyRecord | None:
    """Validate raw API key against DB. Returns record or None."""
    key_hash = hash_api_key(raw_key)
    record   = db.query(APIKeyRecord).filter_by(key_hash=key_hash, active=True).first()
    if record:
        # Update last_used and usage_count atomically
        record.last_used_at = datetime.now(timezone.utc)
        record.usage_count  += 1
        record.monthly_usage += 1
        db.commit()
    return record


# ═══════════════════════════════════════════════════════════════════════════════
# CRUD HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

def store_threat_log(data: dict) -> int:
    db = SessionLocal()
    try:
        log = ThreatLog(**data)
        db.add(log); db.commit(); db.refresh(log)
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
                        duration_ms: int, summary: str, source_ip: str = "", tenant_id: str = ""):
    db = SessionLocal()
    try:
        log = MCPExecutionLog(
            execution_id=exec_id, tool_name=tool, user=user,
            status=status, duration_ms=duration_ms,
            result_summary=summary, source_ip=source_ip,
            tenant_id=tenant_id,
        )
        db.add(log); db.commit()
    except Exception as e:
        db.rollback()
        logger.warning(f"store_execution_log failed (non-fatal): {e}")
    finally:
        db.close()


def store_usage_record(key_prefix: str, tenant_id: str, endpoint: str,
                       tool: str, status_code: int, duration_ms: int, ip: str = ""):
    db = SessionLocal()
    try:
        rec = UsageRecord(
            key_prefix=key_prefix, tenant_id=tenant_id,
            endpoint=endpoint, tool=tool,
            status_code=status_code, duration_ms=duration_ms,
            ip_address=ip,
        )
        db.add(rec); db.commit()
    except Exception as e:
        db.rollback()
        logger.warning(f"store_usage_record failed (non-fatal): {e}")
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


# ─── Redis Utilities ──────────────────────────────────────────────────────────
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
        r = get_redis()
        r.incrby(f"mcp:metrics:{metric}", amount)
        r.expire(f"mcp:metrics:{metric}", 86400)
    except Exception:
        pass


def get_metrics() -> dict:
    try:
        r    = get_redis()
        keys = r.keys("mcp:metrics:*")
        return {k.replace("mcp:metrics:", ""): int(r.get(k) or 0) for k in keys}
    except Exception:
        return {}
