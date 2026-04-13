# backend/app.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# MCP Server v4.0 – Enterprise FastAPI Platform + AI Security Hub Integration

from fastapi import FastAPI, Depends, HTTPException, Request, Header, WebSocket, WebSocketDisconnect, Query, Body
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field, field_validator
from typing import Dict, Any, Optional, List
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import jwt
from datetime import datetime, timedelta, timezone
from passlib.context import CryptContext
from loguru import logger
import os, sys, uuid, time, json, re
from dotenv import load_dotenv

# ─── Environment ──────────────────────────────────────────────────────────────
load_dotenv()
SECRET_KEY                  = os.getenv("SECRET_KEY", "cyberdudebivash-mcp-secret-change-in-prod-2026")
ALGORITHM                   = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("TOKEN_EXPIRE_MINUTES", "60"))
STATIC_API_KEY              = os.getenv("MCP_API_KEY", "cyberdb-api-key-change-me")
ADMIN_PASSWORD              = os.getenv("ADMIN_PASSWORD", "CyberSecure@2026!")
ANALYST_PASSWORD            = os.getenv("ANALYST_PASSWORD", "Analyst@2026!")

# ─── Structured Logging ───────────────────────────────────────────────────────
os.makedirs("logs", exist_ok=True)
logger.remove()
logger.add(
    sys.stdout,
    format="<green>{time:HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{message}</cyan>",
    level="INFO", colorize=True
)
logger.add("logs/mcp_server.log",   rotation="50 MB", retention="90 days",  level="DEBUG",   enqueue=True)
logger.add("logs/mcp_security.log", rotation="10 MB", retention="180 days", level="WARNING", enqueue=True,
           filter=lambda r: r["level"].no >= 30)

# ─── FastAPI App ──────────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address, default_limits=["300/minute"])

app = FastAPI(
    title="CYBERDUDEBIVASH MCP Server",
    description="""
## 🛡 CYBERDUDEBIVASH Enterprise MCP Security Platform v4.0

**Model Context Protocol Server** — Zero-Trust Cybersecurity AI Execution Engine.

### Core Capabilities
- 🔍 **12 AI/ML Security Tools** via unified MCP engine
- 🧠 **AI Security Hub Integration** — natural language → tool execution
- 🦠 **YARA Scanning** with production rulesets
- 🌐 **Threat Intelligence** with IOC enrichment + DGA detection
- 📊 **SOC Triage** with kill-chain playbooks
- 🔬 **File Forensics**, **Log Correlation**, **Risk Scoring**
- ⚡ **Real-time WebSocket** threat feed
- 🔑 **API Key Monetization** with multi-tenant isolation
- 📈 **Usage Tracking & Billing-ready** infrastructure

### Authentication
- `POST /api/v1/token` → JWT Bearer token (username/password)
- `X-API-Key` header → API key (tenant-scoped)
    """,
    version="4.0.0",
    docs_url="/api/v1/docs",
    redoc_url="/api/v1/redoc",
    openapi_url="/api/v1/openapi.json",
    contact={"name": "CYBERDUDEBIVASH", "url": "https://cyberdudebivash.in"},
    license_info={"name": "Proprietary", "url": "https://cyberdudebivash.com"},
)
app.state.limiter = limiter

# ─── Middleware Stack ──────────────────────────────────────────────────────────
app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,https://mcp.cyberdudebivash.in").split(","),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID", "X-Process-Time"],
)

@app.middleware("http")
async def request_telemetry_middleware(request: Request, call_next):
    request_id = str(uuid.uuid4())[:8]
    t_start    = time.perf_counter()
    request.state.request_id = request_id
    response   = await call_next(request)
    duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
    response.headers["X-Request-ID"]   = request_id
    response.headers["X-Process-Time"] = f"{duration_ms}ms"
    response.headers["X-Powered-By"]   = "CYBERDUDEBIVASH-MCP/4.0"
    level = "WARNING" if response.status_code >= 400 else "INFO"
    client_ip = request.client.host if request.client else "unknown"
    logger.log(level, f"[{request_id}] {request.method} {request.url.path} → {response.status_code} ({duration_ms}ms) | IP={client_ip}")
    try:
        from database import incr_metric
        incr_metric(f"http.{response.status_code}")
        incr_metric("http.requests.total")
    except Exception:
        pass
    return response

# ─── Exception Handlers ───────────────────────────────────────────────────────
@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    client_ip = request.client.host if request.client else "unknown"
    logger.warning(f"[RATE_LIMIT] {client_ip} | {request.url.path}")
    return JSONResponse(status_code=429, content={
        "error": "rate_limit_exceeded",
        "detail": "Too many requests. Please slow down.",
        "retry_after": 60,
    })

@app.exception_handler(404)
async def not_found_handler(request: Request, exc: Exception):
    return JSONResponse(status_code=404, content={"error": "not_found", "path": str(request.url.path)})

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception | {request.url} | {type(exc).__name__}: {exc}")
    return JSONResponse(status_code=500, content={
        "error": "internal_server_error",
        "request_id": getattr(request.state, "request_id", "unknown"),
    })

# ─── Auth Helpers ─────────────────────────────────────────────────────────────
pwd_context   = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/token")

USERS_DB: Dict[str, Dict] = {
    "admin": {
        "hashed_password": pwd_context.hash(ADMIN_PASSWORD),
        "role": "admin",
        "scopes": ["tasks:read", "tasks:write", "admin:read", "admin:write", "ai:analyze", "ai:workflow"],
    },
    "analyst": {
        "hashed_password": pwd_context.hash(ANALYST_PASSWORD),
        "role": "analyst",
        "scopes": ["tasks:read", "tasks:write", "ai:analyze"],
    },
}


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire    = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire, "iat": datetime.now(timezone.utc), "jti": str(uuid.uuid4())})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(token: str = Depends(oauth2_scheme)) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if not payload.get("sub"):
            raise HTTPException(status_code=401, detail="Invalid token payload")
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")


def require_admin(token: dict = Depends(verify_token)) -> dict:
    if "admin:read" not in token.get("scopes", []):
        raise HTTPException(status_code=403, detail="Admin role required")
    return token


def verify_static_api_key(x_api_key: str = Header(None)) -> str:
    """Verify static env-based API key (legacy / internal)."""
    if x_api_key != STATIC_API_KEY:
        raise HTTPException(status_code=403, detail="Invalid or missing X-API-Key header")
    return x_api_key


def verify_tenant_api_key(request: Request, x_api_key: str = Header(None)):
    """Verify tenant API key from DB. Returns APIKeyRecord or raises 403."""
    if not x_api_key:
        raise HTTPException(status_code=403, detail="X-API-Key header required")
    from database import SessionLocal, validate_api_key_db
    db = SessionLocal()
    try:
        record = validate_api_key_db(x_api_key, db)
        if not record:
            raise HTTPException(status_code=403, detail="Invalid or revoked API key")
        if record.expires_at and record.expires_at < datetime.now(timezone.utc):
            raise HTTPException(status_code=403, detail="API key expired")
        return record
    finally:
        db.close()


# ─── MCP Engine Singleton ─────────────────────────────────────────────────────
from mcp_engine import MCPEngine
mcp = MCPEngine()

# ─── WebSocket Manager ────────────────────────────────────────────────────────
class ConnectionManager:
    def __init__(self):
        self.active: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)
        logger.info(f"[WS] Client connected | total={len(self.active)}")

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)
        logger.info(f"[WS] Client disconnected | total={len(self.active)}")

    async def broadcast(self, message: dict):
        payload = json.dumps(message, default=str)
        dead    = []
        for ws in self.active:
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

ws_manager = ConnectionManager()

# ═══════════════════════════════════════════════════════════════════════════════
# PYDANTIC SCHEMAS
# ═══════════════════════════════════════════════════════════════════════════════

class MCPRunRequest(BaseModel):
    tool: str            = Field(..., example="threat_intel")
    args: Dict[str, Any] = Field(default_factory=dict)

class AnalyzeRequest(BaseModel):
    logs: List[str] = Field(..., min_length=1, max_length=10000)

class YaraRequest(BaseModel):
    file_path:   str           = Field(default="", example="/tmp/sample.exe")
    rules_path:  str           = Field(default="rules/default.yar")
    scan_string: Optional[str] = Field(default=None)

class ThreatRequest(BaseModel):
    indicator:      str = Field(..., example="evil.tk")
    indicator_type: str = Field(default="domain")

class IOCBulkRequest(BaseModel):
    indicators: List[Dict[str, str]] = Field(..., example=[{"indicator": "evil.tk", "type": "domain"}])

class TaskRequest(BaseModel):
    task_type: str          = Field(..., example="soc_triage")
    target:    str          = Field(..., min_length=1, max_length=512)
    params:    Dict[str, Any] = Field(default_factory=dict)
    priority:  str          = Field(default="normal", pattern="^(critical|high|normal|low)$")

class IOCIngestRequest(BaseModel):
    indicator:    str        = Field(..., example="malware.xyz")
    ioc_type:     str        = Field(..., example="domain")
    threat_class: str        = Field(default="unknown")
    confidence:   float      = Field(default=0.8, ge=0.0, le=1.0)
    source:       str        = Field(default="manual")
    tags:         List[str]  = Field(default_factory=list)

class LogCorrelateRequest(BaseModel):
    logs: List[str] = Field(..., min_length=1)
    time_window_minutes: int = Field(default=15, ge=1, le=1440)

class LateralMovementRequest(BaseModel):
    auth_logs: List[str] = Field(..., min_length=1)
    threshold: int       = Field(default=3, ge=2, le=20)

class FileForensicsRequest(BaseModel):
    file_path: str = Field(..., example="/tmp/suspicious.exe")

class RiskScoreRequest(BaseModel):
    asset:             str       = Field(..., example="web-server-01")
    open_ports:        List[int] = Field(default_factory=list)
    vulnerabilities:   List[str] = Field(default_factory=list)
    exposure:          str       = Field(default="internet")
    last_patched_days: int       = Field(default=0)
    critical_data:     bool      = Field(default=False)

class IOCExtractRequest(BaseModel):
    text: str = Field(..., example="attacker used 192.168.1.1 and malware.tk")

class AlertRuleRequest(BaseModel):
    name:        str          = Field(..., example="High Risk Alert")
    description: str          = Field(default="")
    condition:   Dict[str, Any] = Field(default_factory=dict)
    severity:    str          = Field(default="medium", pattern="^(critical|high|medium|low)$")
    webhook_url: Optional[str] = Field(default=None)

# ── AI Security Hub Schemas ──────────────────────────────────────────────────
class AIChatExecuteRequest(BaseModel):
    message: str           = Field(..., example="analyze logs for anomalies", min_length=3, max_length=2048)
    context: Dict[str, Any] = Field(default_factory=dict)
    session_id: Optional[str] = Field(default=None)

class AIWorkflowRequest(BaseModel):
    workflow_type: str       = Field(..., example="ioc_hunt")
    target:        str       = Field(..., example="192.168.1.100")
    params:        Dict[str, Any] = Field(default_factory=dict)

# ── API Key Management Schemas ───────────────────────────────────────────────
class TenantCreateRequest(BaseModel):
    name:          str           = Field(..., example="Acme Security Inc.")
    plan:          str           = Field(default="free", pattern="^(free|starter|pro|enterprise)$")
    contact_email: Optional[str] = Field(default=None)

class APIKeyCreateRequest(BaseModel):
    tenant_id: str          = Field(..., example="tenant_abc123")
    label:     str          = Field(default="default", example="Production Key")
    tier:      str          = Field(default="free", pattern="^(free|starter|pro|enterprise)$")


# ═══════════════════════════════════════════════════════════════════════════════
# ROUTES
# ═══════════════════════════════════════════════════════════════════════════════

# ─── System ───────────────────────────────────────────────────────────────────
@app.get("/", tags=["System"], include_in_schema=False)
async def root():
    return {
        "service": "CYBERDUDEBIVASH MCP Server",
        "version": "4.0.0",
        "status":  "operational",
        "docs":    "/api/v1/docs",
        "message": "CYBERDUDEBIVASH MCP Server — AI Cyber Brain",
    }

@app.get("/api/v1/health", tags=["System"], summary="Health Check")
async def health_check():
    from database import get_redis, SessionLocal
    import sqlalchemy
    checks: Dict[str, str] = {"api": "ok", "database": "unknown", "redis": "unknown"}
    try:
        db = SessionLocal()
        db.execute(sqlalchemy.text("SELECT 1"))
        db.close()
        checks["database"] = "ok"
    except Exception as e:
        checks["database"] = f"error: {str(e)[:60]}"
    try:
        get_redis().ping()
        checks["redis"] = "ok"
    except Exception as e:
        checks["redis"] = f"error: {str(e)[:60]}"

    all_ok = all(v == "ok" for v in checks.values())
    return JSONResponse(
        status_code=200 if all_ok else 207,
        content={
            "status":          "operational" if all_ok else "degraded",
            "checks":          checks,
            "service":         "CYBERDUDEBIVASH MCP Server",
            "version":         "4.0.0",
            "timestamp":       datetime.now(timezone.utc).isoformat(),
            "tools_available": len(mcp.list_tools()),
        },
    )

@app.get("/api/v1/metrics", tags=["System"], summary="Platform Metrics (Admin)")
async def get_metrics(token: dict = Depends(require_admin)):
    from database import get_metrics as db_metrics
    return {
        "metrics":     db_metrics(),
        "engine_stats": mcp.stats(),
        "timestamp":   datetime.now(timezone.utc).isoformat(),
    }

@app.get("/api/v1/tools", tags=["System"], summary="List Available MCP Tools")
async def list_tools(token: dict = Depends(verify_token)):
    return {"tools": mcp.tool_info(), "total": len(mcp.list_tools()), "version": mcp.VERSION}

@app.get("/api/v1/prometheus", tags=["System"], include_in_schema=False)
async def prometheus_metrics(token: dict = Depends(require_admin)):
    from database import get_metrics as db_metrics
    m     = db_metrics()
    lines = ["# HELP cyberdudebivash_mcp MCP Server Metrics", "# TYPE cyberdudebivash_mcp counter"]
    for k, v in m.items():
        lines.append(f'cyberdudebivash_mcp{{key="{k}"}} {v}')
    return Response(content="\n".join(lines), media_type="text/plain; version=0.0.4")


# ─── Authentication ───────────────────────────────────────────────────────────
@app.post("/api/v1/token", tags=["Auth"], summary="Authenticate → JWT Token")
@limiter.limit("5/minute")
async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    user_data = USERS_DB.get(form_data.username)
    if not user_data or not pwd_context.verify(form_data.password, user_data["hashed_password"]):
        logger.warning(f"[AUTH] ❌ Failed login: user={form_data.username} ip={request.client.host if request.client else 'unknown'}")
        try:
            from database import incr_metric
            incr_metric("auth.failed")
        except Exception:
            pass
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({
        "sub":    form_data.username,
        "role":   user_data["role"],
        "scopes": user_data["scopes"],
    })
    logger.info(f"[AUTH] ✅ Login: user={form_data.username} role={user_data['role']}")
    return {
        "access_token": token,
        "token_type":   "bearer",
        "expires_in":   ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "role":         user_data["role"],
        "scopes":       user_data["scopes"],
    }

@app.get("/api/v1/me", tags=["Auth"], summary="Current user info")
async def me(token: dict = Depends(verify_token)):
    return {"username": token.get("sub"), "role": token.get("role"), "scopes": token.get("scopes", [])}


# ─── MCP Core ─────────────────────────────────────────────────────────────────
@app.post("/api/v1/mcp/run", tags=["MCP"], summary="Execute any MCP tool")
@limiter.limit("60/minute")
async def mcp_run(request: Request, payload: MCPRunRequest, token: dict = Depends(verify_token)):
    exec_id = str(uuid.uuid4())
    t_start = time.perf_counter()
    logger.info(f"[MCP] Tool={payload.tool} exec_id={exec_id[:8]} user={token.get('sub')}")
    try:
        result = mcp.execute(
            payload.tool, payload.args,
            user=token.get("sub", "anon"),
            source_ip=request.client.host if request.client else "",
        )
        duration_ms = int((time.perf_counter() - t_start) * 1000)
        await ws_manager.broadcast({
            "type": "tool_execution", "tool": payload.tool,
            "exec_id": exec_id[:8], "duration_ms": duration_ms, "user": token.get("sub"),
        })
        return {
            "tool":         payload.tool,
            "status":       "success",
            "execution_id": exec_id,
            "duration_ms":  duration_ms,
            "result":       result,
            "timestamp":    datetime.now(timezone.utc).isoformat(),
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"[MCP] Tool execution failed: {payload.tool} | {e}")
        raise HTTPException(status_code=500, detail=f"Tool execution failed: {str(e)}")


# ─── Analysis Endpoints ───────────────────────────────────────────────────────
@app.post("/api/v1/analyze", tags=["Analysis"], summary="ML Anomaly Detection")
@limiter.limit("30/minute")
async def run_analyze(request: Request, payload: AnalyzeRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("anomaly_detection", {"logs": payload.logs}, user=token.get("sub", "anon"))
    return {"status": "success", "result": result, "timestamp": datetime.now(timezone.utc).isoformat()}

@app.post("/api/v1/yara", tags=["YARA"], summary="YARA File / String Scan")
@limiter.limit("20/minute")
async def run_yara(request: Request, payload: YaraRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("yara_scan", {
        "file_path":   payload.file_path,
        "rules_path":  payload.rules_path,
        "scan_string": payload.scan_string,
    }, user=token.get("sub", "anon"))
    return {"status": "success", "result": result, "timestamp": datetime.now(timezone.utc).isoformat()}

@app.post("/api/v1/threats", tags=["Threat Intel"], summary="IOC Threat Intel Lookup")
@limiter.limit("60/minute")
async def run_threat_intel(request: Request, payload: ThreatRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("threat_intel", {"indicator": payload.indicator, "type": payload.indicator_type}, user=token.get("sub", "anon"))
    return {"status": "success", "result": result, "timestamp": datetime.now(timezone.utc).isoformat()}

@app.post("/api/v1/threats/bulk", tags=["Threat Intel"], summary="Bulk IOC Lookup")
@limiter.limit("10/minute")
async def bulk_threat_intel(request: Request, payload: IOCBulkRequest, token: dict = Depends(verify_token)):
    results = []
    for item in payload.indicators[:100]:
        r = mcp.execute("threat_intel", {"indicator": item["indicator"], "type": item.get("type", "ip")}, user=token.get("sub", "anon"))
        results.append({"indicator": item["indicator"], "result": r})
    return {"status": "success", "count": len(results), "results": results}

@app.post("/api/v1/ioc/extract", tags=["Threat Intel"], summary="Extract IOCs from raw text")
@limiter.limit("30/minute")
async def ioc_extract(request: Request, payload: IOCExtractRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("ioc_extract", {"text": payload.text}, user=token.get("sub", "anon"))
    return {"status": "success", "result": result}

@app.post("/api/v1/correlate", tags=["SOC"], summary="Multi-source Log Correlation")
@limiter.limit("20/minute")
async def log_correlate(request: Request, payload: LogCorrelateRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("log_correlation", {"logs": payload.logs, "time_window_minutes": payload.time_window_minutes}, user=token.get("sub", "anon"))
    return {"status": "success", "result": result}

@app.post("/api/v1/lateral-movement", tags=["SOC"], summary="Lateral Movement Detection")
@limiter.limit("20/minute")
async def lateral_movement(request: Request, payload: LateralMovementRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("lateral_movement", {"auth_logs": payload.auth_logs, "threshold": payload.threshold}, user=token.get("sub", "anon"))
    return {"status": "success", "result": result}

@app.post("/api/v1/forensics", tags=["Forensics"], summary="Static File Forensics")
@limiter.limit("10/minute")
async def file_forensics(request: Request, payload: FileForensicsRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("file_forensics", {"file_path": payload.file_path}, user=token.get("sub", "anon"))
    return {"status": "success", "result": result}

@app.post("/api/v1/risk-score", tags=["Risk"], summary="Asset Risk Scoring")
@limiter.limit("30/minute")
async def risk_score(request: Request, payload: RiskScoreRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("risk_score", payload.model_dump(), user=token.get("sub", "anon"))
    return {"status": "success", "result": result}


# ═══════════════════════════════════════════════════════════════════════════════
# AI SECURITY HUB INTEGRATION LAYER
# ═══════════════════════════════════════════════════════════════════════════════

# Tool suggestion map — NLP keyword → MCP tool
_AI_TOOL_KEYWORDS: Dict[str, List[str]] = {
    "anomaly_detection":  ["anomaly", "anomalies", "ml", "machine learning", "log", "logs", "unusual", "detect"],
    "yara_scan":          ["yara", "malware", "scan", "file", "signature", "virus", "payload"],
    "threat_intel":       ["threat", "intel", "ioc", "indicator", "domain", "ip", "hash", "reputation"],
    "soc_triage":         ["triage", "soc", "incident", "alert", "investigation", "hunt"],
    "log_correlation":    ["correlate", "correlation", "multi-source", "timeline", "event"],
    "lateral_movement":   ["lateral", "movement", "pivoting", "credential", "auth", "login"],
    "risk_score":         ["risk", "score", "asset", "vulnerability", "exposure", "patch"],
    "ioc_extract":        ["extract", "ioc", "indicators", "raw", "text", "parse"],
    "file_forensics":     ["forensics", "forensic", "hash", "static", "analysis", "binary"],
    "network_recon":      ["network", "recon", "reconnaissance", "passive", "dns", "port"],
    "vulnerability_score":["cvss", "vulnerability", "cve", "severity", "score"],
    "pentest":            ["pentest", "penetration", "test", "red team", "exploit"],
}

# Pre-defined multi-step workflows
_WORKFLOWS: Dict[str, List[Dict]] = {
    "ioc_hunt": [
        {"tool": "threat_intel",    "args_key": "target", "arg_map": {"indicator": "target", "type": "ip"}},
        {"tool": "ioc_extract",     "args_key": "target", "arg_map": {"text": "target"}},
        {"tool": "anomaly_detection","args_key": None,    "arg_map": {"logs": []}},
    ],
    "full_triage": [
        {"tool": "soc_triage",      "args_key": "target", "arg_map": {"target": "target"}},
        {"tool": "threat_intel",    "args_key": "target", "arg_map": {"indicator": "target", "type": "domain"}},
        {"tool": "risk_score",      "args_key": "target", "arg_map": {"asset": "target", "exposure": "internet"}},
    ],
    "malware_analysis": [
        {"tool": "yara_scan",       "args_key": "target", "arg_map": {"file_path": "target", "rules_path": "rules/default.yar"}},
        {"tool": "file_forensics",  "args_key": "target", "arg_map": {"file_path": "target"}},
        {"tool": "risk_score",      "args_key": "target", "arg_map": {"asset": "target", "exposure": "internal"}},
    ],
    "network_investigation": [
        {"tool": "network_recon",   "args_key": "target", "arg_map": {"target": "target"}},
        {"tool": "threat_intel",    "args_key": "target", "arg_map": {"indicator": "target", "type": "ip"}},
        {"tool": "lateral_movement","args_key": None,     "arg_map": {"auth_logs": [], "threshold": 3}},
    ],
}


def _suggest_tool(message: str) -> Optional[str]:
    """NLP keyword-based tool suggestion from natural language input."""
    msg_lower = message.lower()
    scores: Dict[str, int] = {}
    for tool, keywords in _AI_TOOL_KEYWORDS.items():
        scores[tool] = sum(1 for kw in keywords if kw in msg_lower)
    best_tool = max(scores, key=scores.get)
    return best_tool if scores[best_tool] > 0 else "soc_triage"


def _extract_target_from_message(message: str) -> Optional[str]:
    """Extract IOC/target from natural language message."""
    patterns = [
        r'\b(?:\d{1,3}\.){3}\d{1,3}\b',                      # IPv4
        r'\b[a-fA-F0-9]{32,64}\b',                            # MD5/SHA hash
        r'\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|tk|xyz|ru|cn|in|info|biz|co)\b',  # domain
        r'https?://[^\s]+',                                    # URL
    ]
    for pat in patterns:
        match = re.search(pat, message)
        if match:
            return match.group(0)
    # fallback: extract quoted string
    quoted = re.search(r'"([^"]+)"', message)
    return quoted.group(1) if quoted else None


@app.post("/api/v1/ai/analyze", tags=["AI Security Hub"], summary="AI-powered security analysis")
@limiter.limit("30/minute")
async def ai_analyze(request: Request, payload: AIChatExecuteRequest, token: dict = Depends(verify_token)):
    """
    Accept natural language or structured security data.
    Auto-selects the best tool, executes it, and returns structured + human-readable output.
    """
    exec_id   = str(uuid.uuid4())
    t_start   = time.perf_counter()
    tool_name = _suggest_tool(payload.message)
    target    = _extract_target_from_message(payload.message) or payload.context.get("target", "unknown")
    user      = token.get("sub", "anon")

    logger.info(f"[AI-HUB] analyze | tool={tool_name} target={target} user={user} exec_id={exec_id[:8]}")

    # Build args based on suggested tool
    arg_builders: Dict[str, Dict] = {
        "threat_intel":    {"indicator": target, "type": "ip" if re.match(r'^\d+\.\d+\.\d+\.\d+$', target) else "domain"},
        "anomaly_detection":{"logs": payload.context.get("logs", [payload.message])},
        "yara_scan":       {"file_path": target, "rules_path": "rules/default.yar"},
        "soc_triage":      {"target": target},
        "log_correlation": {"logs": payload.context.get("logs", [payload.message]), "time_window_minutes": 15},
        "lateral_movement":{"auth_logs": payload.context.get("logs", [payload.message]), "threshold": 3},
        "risk_score":      {"asset": target, "open_ports": payload.context.get("open_ports", []), "exposure": "internet"},
        "ioc_extract":     {"text": payload.message},
        "file_forensics":  {"file_path": target},
        "network_recon":   {"target": target},
        "vulnerability_score": {"cve_id": target, "base_score": 7.0},
        "pentest":         {"target": target},
    }
    args   = arg_builders.get(tool_name, {"target": target})
    result = mcp.execute(tool_name, args, user=user, source_ip=request.client.host if request.client else "")

    duration_ms    = int((time.perf_counter() - t_start) * 1000)
    risk_level     = _extract_risk_level(result)
    recommendations = _build_recommendations(tool_name, result, risk_level)
    summary        = _build_summary(tool_name, target, result, risk_level)

    await ws_manager.broadcast({
        "type": "ai_analysis", "tool": tool_name, "exec_id": exec_id[:8],
        "risk_level": risk_level, "user": user,
    })

    return {
        "execution_id":      exec_id,
        "tool_selected":     tool_name,
        "target":            target,
        "summary":           summary,
        "technical_output":  result,
        "risk_level":        risk_level,
        "recommended_actions": recommendations,
        "duration_ms":       duration_ms,
        "timestamp":         datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/v1/ai/tool-suggest", tags=["AI Security Hub"], summary="Suggest best MCP tool for input")
@limiter.limit("60/minute")
async def ai_tool_suggest(request: Request, payload: AIChatExecuteRequest, token: dict = Depends(verify_token)):
    """Returns the best-match tool and explanation for a natural language security query."""
    msg_lower   = payload.message.lower()
    tool_scores = {}
    for tool, keywords in _AI_TOOL_KEYWORDS.items():
        tool_scores[tool] = sum(1 for kw in keywords if kw in msg_lower)

    ranked = sorted(tool_scores.items(), key=lambda x: x[1], reverse=True)
    top3   = [{"tool": t, "score": s, "description": mcp.tool_info().get(t, {}).get("description", "")}
              for t, s in ranked[:3] if s > 0]

    return {
        "input":          payload.message,
        "best_tool":      ranked[0][0] if ranked else "soc_triage",
        "confidence":     min(1.0, ranked[0][1] / 3.0) if ranked else 0.0,
        "top_suggestions": top3,
        "available_tools": mcp.list_tools(),
    }


@app.post("/api/v1/ai/chat-execute", tags=["AI Security Hub"], summary="Natural language → tool execution")
@limiter.limit("20/minute")
async def ai_chat_execute(request: Request, payload: AIChatExecuteRequest, token: dict = Depends(verify_token)):
    """
    Conversational interface: accepts free-text security commands,
    maps to MCP tools, executes, and returns structured + human-readable responses.
    """
    exec_id   = str(uuid.uuid4())
    t_start   = time.perf_counter()
    user      = token.get("sub", "anon")
    tool_name = _suggest_tool(payload.message)
    target    = _extract_target_from_message(payload.message) or payload.context.get("target", payload.message[:100])

    # Handle explicit tool override in context
    if payload.context.get("tool"):
        tool_name = payload.context["tool"]

    logger.info(f"[AI-CHAT] tool={tool_name} session={payload.session_id} user={user}")

    arg_map: Dict[str, Any] = {
        "threat_intel":     {"indicator": target, "type": "domain"},
        "anomaly_detection":{"logs": payload.context.get("logs", [payload.message])},
        "yara_scan":        {"file_path": target, "rules_path": "rules/default.yar"},
        "soc_triage":       {"target": target},
        "ioc_extract":      {"text": payload.message},
        "log_correlation":  {"logs": payload.context.get("logs", [payload.message]), "time_window_minutes": 15},
        "risk_score":       {"asset": target, "exposure": "internet"},
        "file_forensics":   {"file_path": target},
        "network_recon":    {"target": target},
        "lateral_movement": {"auth_logs": payload.context.get("logs", [payload.message]), "threshold": 3},
        "vulnerability_score": {"cve_id": target, "base_score": 7.0},
        "pentest":          {"target": target},
    }
    args   = arg_map.get(tool_name, {"target": target})
    result = mcp.execute(tool_name, args, user=user, source_ip=request.client.host if request.client else "")

    duration_ms  = int((time.perf_counter() - t_start) * 1000)
    risk_level   = _extract_risk_level(result)
    summary      = _build_summary(tool_name, target, result, risk_level)
    actions      = _build_recommendations(tool_name, result, risk_level)

    return {
        "session_id":        payload.session_id or exec_id[:8],
        "execution_id":      exec_id,
        "user_message":      payload.message,
        "tool_executed":     tool_name,
        "target_extracted":  target,
        "summary":           summary,
        "technical_output":  result,
        "risk_level":        risk_level,
        "recommended_actions": actions,
        "duration_ms":       duration_ms,
        "timestamp":         datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/v1/ai/workflow", tags=["AI Security Hub"], summary="Multi-step security workflow")
@limiter.limit("10/minute")
async def ai_workflow(request: Request, payload: AIWorkflowRequest, token: dict = Depends(verify_token)):
    """
    Chain multiple MCP tools into a security workflow.
    Available workflows: ioc_hunt, full_triage, malware_analysis, network_investigation
    """
    if payload.workflow_type not in _WORKFLOWS:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown workflow: '{payload.workflow_type}'. Available: {list(_WORKFLOWS.keys())}",
        )

    exec_id  = str(uuid.uuid4())
    t_start  = time.perf_counter()
    user     = token.get("sub", "anon")
    workflow = _WORKFLOWS[payload.workflow_type]
    steps    = []

    logger.info(f"[AI-WORKFLOW] type={payload.workflow_type} target={payload.target} user={user}")

    for step in workflow:
        step_start = time.perf_counter()
        tool       = step["tool"]
        # Build args, substituting "target" placeholder with actual target
        args = {}
        for k, v in step["arg_map"].items():
            if v == "target":
                args[k] = payload.target
            elif isinstance(v, list) and len(v) == 0:
                # Use logs from params if provided
                args[k] = payload.params.get(k, [payload.target])
            else:
                args[k] = payload.params.get(k, v)

        try:
            result     = mcp.execute(tool, args, user=user)
            step_ms    = int((time.perf_counter() - step_start) * 1000)
            risk_level = _extract_risk_level(result)
            steps.append({
                "step":      len(steps) + 1,
                "tool":      tool,
                "status":    "success",
                "risk_level": risk_level,
                "result":    result,
                "duration_ms": step_ms,
            })
        except Exception as e:
            logger.error(f"[AI-WORKFLOW] Step failed: {tool} | {e}")
            steps.append({"step": len(steps) + 1, "tool": tool, "status": "error", "error": str(e)})

    total_ms   = int((time.perf_counter() - t_start) * 1000)
    max_risk   = _aggregate_risk([s.get("risk_level", "info") for s in steps])
    all_actions: List[str] = []
    for s in steps:
        all_actions.extend(_build_recommendations(s["tool"], s.get("result", {}), s.get("risk_level", "info")))

    return {
        "execution_id":   exec_id,
        "workflow":       payload.workflow_type,
        "target":         payload.target,
        "steps":          steps,
        "total_steps":    len(steps),
        "overall_risk":   max_risk,
        "recommended_actions": list(dict.fromkeys(all_actions)),  # deduplicated
        "total_duration_ms": total_ms,
        "timestamp":      datetime.now(timezone.utc).isoformat(),
    }


# ─── AI Hub Helper Functions ──────────────────────────────────────────────────
def _extract_risk_level(result: Any) -> str:
    if not isinstance(result, dict):
        return "info"
    risk = (result.get("risk_level") or result.get("risk") or result.get("verdict") or "info")
    mapping = {
        "critical": "critical", "high": "high", "medium": "medium", "low": "low",
        "malicious": "critical", "suspicious": "high", "internal": "low", "clean": "low",
        "error": "unknown",
    }
    return mapping.get(str(risk).lower(), "info")


def _aggregate_risk(risk_levels: List[str]) -> str:
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": 0}
    return max(risk_levels, key=lambda r: order.get(r, 0), default="info")


def _build_summary(tool: str, target: str, result: Any, risk_level: str) -> str:
    summaries = {
        "threat_intel":    f"Threat intelligence lookup for '{target}' returned risk level '{risk_level}'.",
        "anomaly_detection": f"ML anomaly detection identified {result.get('anomaly_count', 0)} anomalies in {result.get('total_logs', 0)} log entries.",
        "yara_scan":       f"YARA scan of '{target}' matched {result.get('match_count', 0)} rule(s).",
        "soc_triage":      f"SOC triage for '{target}' completed with risk: {risk_level}.",
        "log_correlation": f"Log correlation found {len(result.get('correlated_events', []))} correlated events.",
        "lateral_movement":f"Lateral movement analysis detected {len(result.get('suspicious_hosts', []))} suspicious hosts.",
        "risk_score":      f"Asset '{target}' scored {result.get('risk_score', 0)}/100 risk ({risk_level}).",
        "ioc_extract":     f"IOC extraction found {result.get('total_iocs', 0)} indicators in the provided text.",
        "file_forensics":  f"File forensics on '{target}' completed. Suspicious indicators: {result.get('suspicious_indicators', 0)}.",
        "network_recon":   f"Network recon on '{target}' completed with risk: {risk_level}.",
        "vulnerability_score": f"Vulnerability scored at {result.get('cvss_score', 0)} CVSS ({risk_level}).",
        "pentest":         f"Pentest assessment for '{target}' phase: {result.get('phase', 'recon')}.",
    }
    return summaries.get(tool, f"Tool '{tool}' executed on target '{target}' with result: {risk_level}.")


def _build_recommendations(tool: str, result: Any, risk_level: str) -> List[str]:
    base: Dict[str, List[str]] = {
        "critical": [
            "🚨 Immediately isolate affected assets",
            "📋 Initiate incident response protocol",
            "🔒 Block indicators at firewall/EDR",
            "📞 Notify SOC team and management",
        ],
        "high": [
            "⚠️ Escalate to Tier 2 analyst",
            "🔍 Perform deep-dive forensic investigation",
            "🛡 Apply threat hunting across the network",
            "📝 Document all findings for audit trail",
        ],
        "medium": [
            "👁 Monitor indicator for 24-48 hours",
            "📊 Correlate with other security events",
            "🔄 Update detection rules",
        ],
        "low": [
            "📋 Log for future reference",
            "🔍 Continue routine monitoring",
        ],
        "info": ["ℹ️ No immediate action required"],
    }
    recs = base.get(risk_level, base["info"]).copy()
    # Tool-specific additions
    if tool == "yara_scan" and isinstance(result, dict) and result.get("match_count", 0) > 0:
        recs.insert(0, "🦠 Quarantine the matched file immediately")
    if tool == "anomaly_detection" and isinstance(result, dict) and result.get("anomaly_count", 0) > 5:
        recs.insert(0, "📈 High anomaly count — consider full log audit")
    if tool == "lateral_movement" and isinstance(result, dict) and result.get("detected"):
        recs.insert(0, "🔐 Reset credentials for compromised accounts")
    return recs


# ═══════════════════════════════════════════════════════════════════════════════
# API KEY MANAGEMENT (MONETIZATION)
# ═══════════════════════════════════════════════════════════════════════════════

@app.post("/api/v1/admin/tenants", tags=["API Keys (Admin)"], summary="Create new tenant")
@limiter.limit("10/minute")
async def create_tenant(request: Request, payload: TenantCreateRequest, token: dict = Depends(require_admin)):
    from database import SessionLocal, Tenant, TIER_RATE_LIMITS, TIER_MONTHLY_QUOTAS
    db = SessionLocal()
    try:
        tenant_id = f"t_{uuid.uuid4().hex[:12]}"
        tenant = Tenant(
            tenant_id=tenant_id,
            name=payload.name,
            plan=payload.plan,
            contact_email=payload.contact_email,
            rate_limit=TIER_RATE_LIMITS.get(payload.plan, 60),
            monthly_quota=TIER_MONTHLY_QUOTAS.get(payload.plan, 10000),
        )
        db.add(tenant)
        db.commit()
        db.refresh(tenant)
        logger.info(f"[TENANT] Created: {tenant_id} name={payload.name} plan={payload.plan} by {token.get('sub')}")
        return {"status": "created", "tenant_id": tenant_id, "name": payload.name, "plan": payload.plan}
    finally:
        db.close()


@app.get("/api/v1/admin/tenants", tags=["API Keys (Admin)"], summary="List all tenants")
async def list_tenants(token: dict = Depends(require_admin), limit: int = Query(50, le=200)):
    from database import SessionLocal, Tenant
    db = SessionLocal()
    try:
        tenants = db.query(Tenant).filter_by(active=True).limit(limit).all()
        return {
            "count": len(tenants),
            "tenants": [{"tenant_id": t.tenant_id, "name": t.name, "plan": t.plan,
                         "rate_limit": t.rate_limit, "monthly_quota": t.monthly_quota,
                         "created_at": str(t.created_at)} for t in tenants],
        }
    finally:
        db.close()


@app.post("/api/v1/admin/api-keys", tags=["API Keys (Admin)"], summary="Generate API key for tenant")
@limiter.limit("10/minute")
async def create_api_key(request: Request, payload: APIKeyCreateRequest, token: dict = Depends(require_admin)):
    from database import SessionLocal, Tenant, APIKeyRecord, TIER_RATE_LIMITS, TIER_SCOPES, generate_api_key
    db = SessionLocal()
    try:
        tenant = db.query(Tenant).filter_by(tenant_id=payload.tenant_id, active=True).first()
        if not tenant:
            raise HTTPException(status_code=404, detail="Tenant not found")

        raw_key, prefix, key_hash = generate_api_key(payload.tier)
        record = APIKeyRecord(
            key_prefix=prefix,
            key_hash=key_hash,
            tenant_id=payload.tenant_id,
            label=payload.label,
            tier=payload.tier,
            scopes=TIER_SCOPES.get(payload.tier, []),
            rate_limit=TIER_RATE_LIMITS.get(payload.tier, 60),
        )
        db.add(record)
        db.commit()
        logger.info(f"[APIKEY] Created: prefix={prefix} tenant={payload.tenant_id} tier={payload.tier}")
        return {
            "status":    "created",
            "api_key":   raw_key,         # Shown ONCE — store securely
            "prefix":    prefix,
            "tier":      payload.tier,
            "scopes":    TIER_SCOPES.get(payload.tier, []),
            "rate_limit": TIER_RATE_LIMITS.get(payload.tier, 60),
            "warning":   "Store this API key securely. It will not be shown again.",
        }
    finally:
        db.close()


@app.get("/api/v1/admin/api-keys", tags=["API Keys (Admin)"], summary="List API keys by tenant")
async def list_api_keys(tenant_id: str = Query(...), token: dict = Depends(require_admin)):
    from database import SessionLocal, APIKeyRecord
    db = SessionLocal()
    try:
        keys = db.query(APIKeyRecord).filter_by(tenant_id=tenant_id).all()
        return {
            "count": len(keys),
            "api_keys": [{"prefix": k.key_prefix, "label": k.label, "tier": k.tier,
                          "usage_count": k.usage_count, "monthly_usage": k.monthly_usage,
                          "active": k.active, "created_at": str(k.created_at),
                          "last_used_at": str(k.last_used_at) if k.last_used_at else None} for k in keys],
        }
    finally:
        db.close()


@app.delete("/api/v1/admin/api-keys/{prefix}", tags=["API Keys (Admin)"], summary="Revoke API key")
async def revoke_api_key(prefix: str, token: dict = Depends(require_admin)):
    from database import SessionLocal, APIKeyRecord
    db = SessionLocal()
    try:
        record = db.query(APIKeyRecord).filter_by(key_prefix=prefix).first()
        if not record:
            raise HTTPException(status_code=404, detail="API key not found")
        record.active = False
        db.commit()
        logger.info(f"[APIKEY] Revoked: prefix={prefix} by {token.get('sub')}")
        return {"status": "revoked", "prefix": prefix}
    finally:
        db.close()


@app.get("/api/v1/admin/usage", tags=["API Keys (Admin)"], summary="Usage records")
async def get_usage(
    token: dict = Depends(require_admin),
    tenant_id: Optional[str] = Query(None),
    limit: int = Query(100, le=1000),
):
    from database import SessionLocal, UsageRecord
    db = SessionLocal()
    try:
        q = db.query(UsageRecord).order_by(UsageRecord.timestamp.desc())
        if tenant_id:
            q = q.filter_by(tenant_id=tenant_id)
        records = q.limit(limit).all()
        return {
            "count": len(records),
            "records": [{
                "key_prefix": r.key_prefix, "tenant_id": r.tenant_id,
                "endpoint": r.endpoint, "tool": r.tool,
                "status_code": r.status_code, "duration_ms": r.duration_ms,
                "timestamp": str(r.timestamp),
            } for r in records],
        }
    finally:
        db.close()


# ─── Public API Key Endpoint (self-service) ───────────────────────────────────
@app.get("/api/v1/apikey/validate", tags=["API Keys"], summary="Validate API key (self-check)")
async def validate_my_key(record=Depends(verify_tenant_api_key)):
    return {
        "valid":      True,
        "prefix":     record.key_prefix,
        "tier":       record.tier,
        "scopes":     record.scopes,
        "usage_count": record.usage_count,
        "monthly_usage": record.monthly_usage,
        "rate_limit": record.rate_limit,
    }


# ─── MCP Run via API Key ──────────────────────────────────────────────────────
@app.post("/api/v1/apikey/mcp/run", tags=["API Keys"], summary="Execute MCP tool with API key")
@limiter.limit("120/minute")
async def mcp_run_apikey(request: Request, payload: MCPRunRequest, record=Depends(verify_tenant_api_key)):
    """Execute MCP tool using tenant API key authentication."""
    required_scope = "mcp:run"
    if required_scope not in (record.scopes or []):
        raise HTTPException(status_code=403, detail=f"API key missing scope: {required_scope}")

    exec_id = str(uuid.uuid4())
    t_start = time.perf_counter()
    logger.info(f"[APIKEY-MCP] tool={payload.tool} tenant={record.tenant_id} prefix={record.key_prefix}")
    try:
        result     = mcp.execute(payload.tool, payload.args, user=f"apikey:{record.key_prefix}")
        duration_ms = int((time.perf_counter() - t_start) * 1000)
        # Async usage tracking (non-blocking)
        try:
            from database import store_usage_record
            store_usage_record(
                key_prefix=record.key_prefix, tenant_id=record.tenant_id,
                endpoint="/api/v1/apikey/mcp/run", tool=payload.tool,
                status_code=200, duration_ms=duration_ms,
                ip=request.client.host if request.client else "",
            )
        except Exception:
            pass
        return {
            "tool": payload.tool, "status": "success",
            "execution_id": exec_id, "duration_ms": duration_ms,
            "result": result, "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Tool execution failed: {str(e)}")


# ═══════════════════════════════════════════════════════════════════════════════
# IOC DATABASE
# ═══════════════════════════════════════════════════════════════════════════════

@app.post("/api/v1/ioc/ingest", tags=["IOC DB"], summary="Ingest IOC into database")
@limiter.limit("30/minute")
async def ioc_ingest(request: Request, payload: IOCIngestRequest, token: dict = Depends(verify_token)):
    from database import SessionLocal, IOCEntry
    db = SessionLocal()
    try:
        entry = IOCEntry(
            indicator=payload.indicator, ioc_type=payload.ioc_type,
            threat_class=payload.threat_class, confidence=payload.confidence,
            source=payload.source, tags=payload.tags,
        )
        db.add(entry)
        db.commit()
        db.refresh(entry)
        logger.info(f"[IOC] Ingested: {payload.indicator} ({payload.ioc_type}) by {token.get('sub')}")
        return {"status": "success", "id": entry.id, "indicator": payload.indicator}
    finally:
        db.close()


@app.get("/api/v1/ioc/search", tags=["IOC DB"], summary="Search IOC database")
async def ioc_search(indicator: str = Query(...), token: dict = Depends(verify_token)):
    from database import SessionLocal, IOCEntry
    db = SessionLocal()
    try:
        results = db.query(IOCEntry).filter(
            IOCEntry.indicator.ilike(f"%{indicator}%"), IOCEntry.active == True
        ).limit(50).all()
        return {
            "count": len(results),
            "results": [{"id": r.id, "indicator": r.indicator, "type": r.ioc_type,
                         "threat_class": r.threat_class, "confidence": r.confidence,
                         "source": r.source, "tags": r.tags} for r in results],
        }
    finally:
        db.close()


# ═══════════════════════════════════════════════════════════════════════════════
# TASKS (Async Celery)
# ═══════════════════════════════════════════════════════════════════════════════

@app.post("/api/v1/deploy-task", tags=["Tasks"], summary="Queue async task via Celery")
@limiter.limit("10/minute")
async def deploy_task(request: Request, payload: TaskRequest, token: dict = Depends(verify_token)):
    if "tasks:write" not in token.get("scopes", []):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    try:
        from tasks import run_task
        priority_map = {"critical": 0, "high": 3, "normal": 5, "low": 9}
        job = run_task.apply_async(
            args=[payload.task_type, payload.target, payload.params],
            priority=priority_map.get(payload.priority, 5),
        )
        logger.info(f"[TASK] Queued: {payload.task_type} job_id={job.id} by {token.get('sub')}")
        return {"status": "queued", "task_id": job.id, "task_type": payload.task_type, "priority": payload.priority}
    except Exception as e:
        logger.error(f"[TASK] Queue failed: {e}")
        raise HTTPException(status_code=503, detail="Task queue unavailable. Is Redis/Celery running?")


@app.get("/api/v1/task-status/{task_id}", tags=["Tasks"], summary="Get async task status")
async def task_status(task_id: str, token: dict = Depends(verify_token)):
    try:
        from celery.result import AsyncResult
        r = AsyncResult(task_id)
        return {"task_id": task_id, "status": r.status, "result": r.result if r.ready() else None, "failed": r.failed()}
    except Exception:
        raise HTTPException(status_code=503, detail="Task broker unavailable")


# ═══════════════════════════════════════════════════════════════════════════════
# REPORTS & AUDIT
# ═══════════════════════════════════════════════════════════════════════════════

@app.get("/api/v1/reports", tags=["Reports"], summary="Threat logs with pagination")
async def get_reports(
    token: dict = Depends(verify_token),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    risk: Optional[str] = Query(None),
):
    from database import SessionLocal, ThreatLog
    db = SessionLocal()
    try:
        q = db.query(ThreatLog).order_by(ThreatLog.timestamp.desc())
        if risk:
            q = q.filter(ThreatLog.risk == risk)
        total = q.count()
        logs  = q.offset(offset).limit(limit).all()
        return {
            "total": total, "limit": limit, "offset": offset,
            "results": [{
                "id": l.id, "endpoint": l.endpoint, "source_ip": l.source_ip,
                "category": l.category, "risk": l.risk, "risk_score": l.risk_score,
                "details": l.details, "resolved": l.resolved, "timestamp": str(l.timestamp),
            } for l in logs],
        }
    finally:
        db.close()


@app.get("/api/v1/audit/executions", tags=["Reports"], summary="MCP execution audit log")
async def get_execution_log(
    token: dict = Depends(require_admin),
    limit: int = Query(100, ge=1, le=500),
):
    from database import SessionLocal, MCPExecutionLog
    db = SessionLocal()
    try:
        logs = db.query(MCPExecutionLog).order_by(MCPExecutionLog.timestamp.desc()).limit(limit).all()
        return {
            "results": [{
                "id": l.id, "execution_id": l.execution_id, "tool": l.tool_name,
                "user": l.user, "status": l.status, "duration_ms": l.duration_ms,
                "timestamp": str(l.timestamp),
            } for l in logs]
        }
    finally:
        db.close()


@app.patch("/api/v1/reports/{log_id}/resolve", tags=["Reports"], summary="Mark threat log as resolved")
async def resolve_threat(log_id: int, token: dict = Depends(verify_token)):
    from database import SessionLocal, ThreatLog
    db = SessionLocal()
    try:
        log = db.query(ThreatLog).filter_by(id=log_id).first()
        if not log:
            raise HTTPException(status_code=404, detail="Log not found")
        log.resolved      = True
        log.analyst_notes = f"Resolved by {token.get('sub')} at {datetime.now(timezone.utc).isoformat()}"
        db.commit()
        return {"status": "resolved", "id": log_id}
    finally:
        db.close()


# ─── WebSocket: Real-Time Feed ────────────────────────────────────────────────
@app.websocket("/api/v1/ws/feed")
async def websocket_feed(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        await websocket.send_json({
            "type":    "connected",
            "message": "CYBERDUDEBIVASH MCP Live Feed Active",
            "version": "4.0.0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        while True:
            data = await websocket.receive_text()
            await websocket.send_json({"type": "pong", "received": data, "ts": datetime.now(timezone.utc).isoformat()})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
