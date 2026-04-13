# backend/app.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# MCP Server v3.0 – Enterprise FastAPI Platform

from fastapi import FastAPI, Depends, HTTPException, Request, Header, WebSocket, WebSocketDisconnect, Query
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field, validator
from typing import Dict, Any, Optional, List
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import jwt
from datetime import datetime, timedelta, timezone
from passlib.context import CryptContext
from loguru import logger
import os, sys, uuid, time, json
from dotenv import load_dotenv

# ─── Environment ──────────────────────────────────────────────────────────────
load_dotenv()
SECRET_KEY             = os.getenv("SECRET_KEY", "cyberdudebivash-mcp-secret-change-in-prod-2026")
ALGORITHM              = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("TOKEN_EXPIRE_MINUTES", "60"))
API_KEY                = os.getenv("MCP_API_KEY", "cyberdb-api-key-change-me")
ADMIN_PASSWORD         = os.getenv("ADMIN_PASSWORD", "CyberSecure@2026!")

# ─── Structured Logging ───────────────────────────────────────────────────────
os.makedirs("logs", exist_ok=True)
logger.remove()
logger.add(sys.stdout, format="<green>{time:HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{message}</cyan>", level="INFO", colorize=True)
logger.add("logs/mcp_server.log",    rotation="50 MB", retention="90 days",  level="DEBUG",   enqueue=True, serialize=False)
logger.add("logs/mcp_security.log",  rotation="10 MB", retention="180 days", level="WARNING", enqueue=True, filter=lambda r: r["level"].no >= 30)

# ─── FastAPI App ──────────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address, default_limits=["200/minute"])

app = FastAPI(
    title="CYBERDUDEBIVASH MCP Server",
    description="""
## 🛡 CYBERDUDEBIVASH Enterprise MCP Security Platform v3.0

**Model Context Protocol Server** for Zero-Trust Cybersecurity Operations.

### Capabilities
- 🔍 **12 AI/ML Security Tools** via unified MCP engine
- 🧠 **Anomaly Detection** with multi-feature IsolationForest
- 🦠 **YARA Scanning** with 6+ production rulesets
- 🌐 **Threat Intelligence** with IOC enrichment + DGA detection
- 📊 **SOC Triage** with kill-chain playbooks
- 🔬 **File Forensics**, **Log Correlation**, **Risk Scoring**
- ⚡ **Real-time WebSocket** threat feed
- 📈 **Prometheus Metrics** endpoint

### Authentication
Use `POST /api/v1/token` to obtain a JWT Bearer token.
    """,
    version="3.0.0",
    docs_url="/api/v1/docs",
    redoc_url="/api/v1/redoc",
    openapi_url="/api/v1/openapi.json",
    contact={"name": "CYBERDUDEBIVASH", "url": "https://cyberdudebivash.in"},
    license_info={"name": "Proprietary", "url": "https://cyberdudebivash.com"},
)

app.state.limiter = limiter

# ─── Middleware Stack ────────────────────────────────────────────────────────
app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("ALLOWED_ORIGINS", "http://localhost:3000").split(","),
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

    response = await call_next(request)

    duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
    response.headers["X-Request-ID"]    = request_id
    response.headers["X-Process-Time"]  = f"{duration_ms}ms"
    response.headers["X-Powered-By"]    = "CYBERDUDEBIVASH-MCP"

    log_level = "WARNING" if response.status_code >= 400 else "INFO"
    logger.log(log_level, f"[{request_id}] {request.method} {request.url.path} → {response.status_code} ({duration_ms}ms) | IP={request.client.host if request.client else 'unknown'}")

    # Metrics
    try:
        from database import incr_metric
        incr_metric(f"http.{response.status_code}")
        incr_metric("http.requests.total")
    except Exception:
        pass

    return response

# ─── Exception Handlers ──────────────────────────────────────────────────────
@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    logger.warning(f"Rate limit exceeded: {request.client.host if request.client else 'unknown'} | {request.url.path}")
    return JSONResponse(status_code=429, content={"error": "rate_limit_exceeded", "detail": "Too many requests. Slow down.", "retry_after": 60})

@app.exception_handler(404)
async def not_found_handler(request: Request, exc: Exception):
    return JSONResponse(status_code=404, content={"error": "not_found", "path": str(request.url.path)})

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception | {request.url} | {type(exc).__name__}: {exc}")
    return JSONResponse(status_code=500, content={"error": "internal_server_error", "request_id": getattr(request.state, "request_id", "unknown")})

# ─── Auth ────────────────────────────────────────────────────────────────────
pwd_context   = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/token")

USERS_DB: Dict[str, Dict] = {
    "admin": {
        "hashed_password": pwd_context.hash(ADMIN_PASSWORD),
        "role": "admin",
        "scopes": ["tasks:read", "tasks:write", "admin:read", "admin:write"],
    },
    "analyst": {
        "hashed_password": pwd_context.hash(os.getenv("ANALYST_PASSWORD", "Analyst@2026!")),
        "role": "analyst",
        "scopes": ["tasks:read", "tasks:write"],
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

def verify_api_key(x_api_key: str = Header(None)) -> str:
    if x_api_key != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid or missing X-API-Key header")
    return x_api_key

# ─── Pydantic Schemas v3.0 ───────────────────────────────────────────────────
class TaskRequest(BaseModel):
    task_type: str  = Field(..., example="soc_triage")
    target: str     = Field(..., example="192.168.1.100", min_length=1, max_length=512)
    params: Dict[str, Any] = Field(default_factory=dict)
    priority: str   = Field(default="normal", pattern="^(critical|high|normal|low)$")

class MCPRunRequest(BaseModel):
    tool: str            = Field(..., example="threat_intel")
    args: Dict[str, Any] = Field(default_factory=dict)

class AnalyzeRequest(BaseModel):
    logs: List[str] = Field(..., example=["failed login from 10.0.0.1"], min_length=1, max_length=10000)

class YaraRequest(BaseModel):
    file_path:  str = Field(default="", example="/tmp/sample.exe")
    rules_path: str = Field(default="rules/default.yar")
    scan_string: Optional[str] = Field(default=None, example="malicious payload string")

class ThreatRequest(BaseModel):
    indicator:      str = Field(..., example="evil.tk")
    indicator_type: str = Field(default="domain", example="domain")

class IOCBulkRequest(BaseModel):
    indicators: List[Dict[str, str]] = Field(..., example=[{"indicator": "evil.tk", "type": "domain"}])

class AlertRuleRequest(BaseModel):
    name:        str  = Field(..., example="High Risk Alert")
    description: str  = Field(default="")
    condition:   Dict[str, Any] = Field(default_factory=dict)
    severity:    str  = Field(default="medium", pattern="^(critical|high|medium|low)$")
    webhook_url: Optional[str] = Field(default=None)

class IOCIngestRequest(BaseModel):
    indicator:    str   = Field(..., example="malware.xyz")
    ioc_type:     str   = Field(..., example="domain")
    threat_class: str   = Field(default="unknown")
    confidence:   float = Field(default=0.8, ge=0.0, le=1.0)
    source:       str   = Field(default="manual")
    tags:         List[str] = Field(default_factory=list)

class LogCorrelateRequest(BaseModel):
    logs: List[str] = Field(..., min_length=1)
    time_window_minutes: int = Field(default=15, ge=1, le=1440)

class LateralMovementRequest(BaseModel):
    auth_logs: List[str] = Field(..., min_length=1)
    threshold: int = Field(default=3, ge=2, le=20)

class FileForensicsRequest(BaseModel):
    file_path: str = Field(..., example="/tmp/suspicious.exe")

class RiskScoreRequest(BaseModel):
    asset:               str  = Field(..., example="web-server-01")
    open_ports:          List[int] = Field(default_factory=list)
    vulnerabilities:     List[str] = Field(default_factory=list)
    exposure:            str  = Field(default="internet")
    last_patched_days:   int  = Field(default=0)
    critical_data:       bool = Field(default=False)

class IOCExtractRequest(BaseModel):
    text: str = Field(..., example="attacker used 192.168.1.1 and malware.tk")

# ─── MCP Engine Singleton ────────────────────────────────────────────────────
from mcp_engine import MCPEngine
mcp = MCPEngine()

# ─── WebSocket Manager ───────────────────────────────────────────────────────
class ConnectionManager:
    def __init__(self):
        self.active: List[WebSocket] = []
    async def connect(self, ws: WebSocket):
        await ws.accept(); self.active.append(ws)
        logger.info(f"[WS] Client connected | total={len(self.active)}")
    def disconnect(self, ws: WebSocket):
        if ws in self.active: self.active.remove(ws)
        logger.info(f"[WS] Client disconnected | total={len(self.active)}")
    async def broadcast(self, message: dict):
        payload = json.dumps(message, default=str)
        dead = []
        for ws in self.active:
            try: await ws.send_text(payload)
            except Exception: dead.append(ws)
        for ws in dead: self.disconnect(ws)

ws_manager = ConnectionManager()

# ═══════════════════════════════════════════════════════════════════════════════
# ROUTES
# ═══════════════════════════════════════════════════════════════════════════════

# ─── System ──────────────────────────────────────────────────────────────────
@app.get("/", tags=["System"], include_in_schema=False)
async def root():
    return {"service": "CYBERDUDEBIVASH MCP Server", "version": "3.0.0", "status": "operational", "docs": "/api/v1/docs"}

@app.get("/api/v1/health", tags=["System"], summary="Health Check")
async def health_check():
    from database import get_redis, SessionLocal
    checks = {"api": "ok", "database": "unknown", "redis": "unknown"}
    try:
        db = SessionLocal(); db.execute(__import__("sqlalchemy").text("SELECT 1")); db.close()
        checks["database"] = "ok"
    except Exception as e:
        checks["database"] = f"error: {str(e)[:60]}"
    try:
        get_redis().ping(); checks["redis"] = "ok"
    except Exception as e:
        checks["redis"] = f"error: {str(e)[:60]}"

    all_ok = all(v == "ok" for v in checks.values())
    return JSONResponse(
        status_code=200 if all_ok else 207,
        content={"status": "operational" if all_ok else "degraded", "checks": checks,
                 "service": "CYBERDUDEBIVASH MCP Server", "version": "3.0.0",
                 "timestamp": datetime.now(timezone.utc).isoformat(),
                 "tools_available": len(mcp.list_tools())}
    )

@app.get("/api/v1/metrics", tags=["System"], summary="Platform Metrics")
async def get_metrics(token: dict = Depends(require_admin)):
    from database import get_metrics
    return {"metrics": get_metrics(), "engine_stats": mcp.stats(), "timestamp": datetime.now(timezone.utc).isoformat()}

@app.get("/api/v1/tools", tags=["System"], summary="List Available MCP Tools")
async def list_tools(token: dict = Depends(verify_token)):
    return {"tools": mcp.tool_info(), "total": len(mcp.list_tools()), "version": mcp.VERSION}

# ─── Auth ────────────────────────────────────────────────────────────────────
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
    token = create_access_token({"sub": form_data.username, "role": user_data["role"], "scopes": user_data["scopes"]})
    logger.info(f"[AUTH] ✅ Login: user={form_data.username} role={user_data['role']}")
    return {"access_token": token, "token_type": "bearer", "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60, "role": user_data["role"]}

@app.get("/api/v1/me", tags=["Auth"], summary="Current user info")
async def me(token: dict = Depends(verify_token)):
    return {"username": token.get("sub"), "role": token.get("role"), "scopes": token.get("scopes", [])}

# ─── MCP Core ────────────────────────────────────────────────────────────────
@app.post("/api/v1/mcp/run", tags=["MCP"], summary="Execute any MCP tool")
@limiter.limit("60/minute")
async def mcp_run(request: Request, payload: MCPRunRequest, token: dict = Depends(verify_token)):
    exec_id = str(uuid.uuid4())
    t_start = time.perf_counter()
    logger.info(f"[MCP] Tool={payload.tool} exec_id={exec_id[:8]} user={token.get('sub')}")
    try:
        result = mcp.execute(payload.tool, payload.args, user=token.get("sub","anon"), source_ip=request.client.host if request.client else "")
        duration_ms = int((time.perf_counter() - t_start) * 1000)
        # Broadcast to WebSocket clients
        await ws_manager.broadcast({"type": "tool_execution", "tool": payload.tool, "exec_id": exec_id[:8], "duration_ms": duration_ms, "user": token.get("sub")})
        return {"tool": payload.tool, "status": "success", "execution_id": exec_id, "duration_ms": duration_ms, "result": result, "timestamp": datetime.now(timezone.utc).isoformat()}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Tool execution failed: {str(e)}")

# ─── Analysis Endpoints ───────────────────────────────────────────────────────
@app.post("/api/v1/analyze", tags=["Analysis"], summary="ML Anomaly Detection")
@limiter.limit("30/minute")
async def run_analyze(request: Request, payload: AnalyzeRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("anomaly_detection", {"logs": payload.logs}, user=token.get("sub","anon"))
    return {"status": "success", "result": result, "timestamp": datetime.now(timezone.utc).isoformat()}

@app.post("/api/v1/yara", tags=["YARA"], summary="YARA File / String Scan")
@limiter.limit("20/minute")
async def run_yara(request: Request, payload: YaraRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("yara_scan", {"file_path": payload.file_path, "rules_path": payload.rules_path, "scan_string": payload.scan_string}, user=token.get("sub","anon"))
    return {"status": "success", "result": result, "timestamp": datetime.now(timezone.utc).isoformat()}

@app.post("/api/v1/threats", tags=["Threat Intel"], summary="IOC Threat Intel Lookup")
@limiter.limit("60/minute")
async def run_threat_intel(request: Request, payload: ThreatRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("threat_intel", {"indicator": payload.indicator, "type": payload.indicator_type}, user=token.get("sub","anon"))
    return {"status": "success", "result": result, "timestamp": datetime.now(timezone.utc).isoformat()}

@app.post("/api/v1/threats/bulk", tags=["Threat Intel"], summary="Bulk IOC Lookup")
@limiter.limit("10/minute")
async def bulk_threat_intel(request: Request, payload: IOCBulkRequest, token: dict = Depends(verify_token)):
    results = []
    for item in payload.indicators[:100]:
        r = mcp.execute("threat_intel", {"indicator": item["indicator"], "type": item.get("type","ip")}, user=token.get("sub","anon"))
        results.append({"indicator": item["indicator"], "result": r})
    return {"status": "success", "count": len(results), "results": results}

@app.post("/api/v1/ioc/extract", tags=["Threat Intel"], summary="Extract IOCs from raw text")
@limiter.limit("30/minute")
async def ioc_extract(request: Request, payload: IOCExtractRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("ioc_extract", {"text": payload.text}, user=token.get("sub","anon"))
    return {"status": "success", "result": result}

@app.post("/api/v1/correlate", tags=["SOC"], summary="Multi-source Log Correlation")
@limiter.limit("20/minute")
async def log_correlate(request: Request, payload: LogCorrelateRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("log_correlation", {"logs": payload.logs, "time_window_minutes": payload.time_window_minutes}, user=token.get("sub","anon"))
    return {"status": "success", "result": result}

@app.post("/api/v1/lateral-movement", tags=["SOC"], summary="Lateral Movement Detection")
@limiter.limit("20/minute")
async def lateral_movement(request: Request, payload: LateralMovementRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("lateral_movement", {"auth_logs": payload.auth_logs, "threshold": payload.threshold}, user=token.get("sub","anon"))
    return {"status": "success", "result": result}

@app.post("/api/v1/forensics", tags=["Forensics"], summary="Static File Forensics")
@limiter.limit("10/minute")
async def file_forensics(request: Request, payload: FileForensicsRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("file_forensics", {"file_path": payload.file_path}, user=token.get("sub","anon"))
    return {"status": "success", "result": result}

@app.post("/api/v1/risk-score", tags=["Risk"], summary="Asset Risk Scoring")
@limiter.limit("30/minute")
async def risk_score(request: Request, payload: RiskScoreRequest, token: dict = Depends(verify_token)):
    result = mcp.execute("risk_score", payload.dict(), user=token.get("sub","anon"))
    return {"status": "success", "result": result}

@app.post("/api/v1/vuln-score", tags=["Risk"], summary="CVSS 3.1 Vulnerability Scoring")
@limiter.limit("30/minute")
async def vuln_score(request: Request, data: dict, token: dict = Depends(verify_token)):
    result = mcp.execute("vulnerability_score", data, user=token.get("sub","anon"))
    return {"status": "success", "result": result}

@app.post("/api/v1/network-recon", tags=["Recon"], summary="Passive Network Reconnaissance")
@limiter.limit("20/minute")
async def network_recon(request: Request, data: dict, token: dict = Depends(verify_token)):
    result = mcp.execute("network_recon", data, user=token.get("sub","anon"))
    return {"status": "success", "result": result}

# ─── IOC Database Management ─────────────────────────────────────────────────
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
        db.add(entry); db.commit(); db.refresh(entry)
        logger.info(f"[IOC] Ingested: {payload.indicator} ({payload.ioc_type}) by {token.get('sub')}")
        return {"status": "success", "id": entry.id, "indicator": payload.indicator}
    finally:
        db.close()

@app.get("/api/v1/ioc/search", tags=["IOC DB"], summary="Search IOC database")
async def ioc_search(indicator: str = Query(...), token: dict = Depends(verify_token)):
    from database import SessionLocal, IOCEntry
    db = SessionLocal()
    try:
        results = db.query(IOCEntry).filter(IOCEntry.indicator.ilike(f"%{indicator}%"), IOCEntry.active == True).limit(50).all()
        return {"count": len(results), "results": [{"id": r.id, "indicator": r.indicator, "type": r.ioc_type, "threat_class": r.threat_class, "confidence": r.confidence, "source": r.source, "tags": r.tags} for r in results]}
    finally:
        db.close()

# ─── Tasks (Async Celery) ────────────────────────────────────────────────────
@app.post("/api/v1/deploy-task", tags=["Tasks"], summary="Queue async task via Celery")
@limiter.limit("10/minute")
async def deploy_task(request: Request, payload: TaskRequest, token: dict = Depends(verify_token)):
    if "tasks:write" not in token.get("scopes", []):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    try:
        from tasks import run_task
        job = run_task.apply_async(args=[payload.task_type, payload.target, payload.params], priority={"critical":0,"high":3,"normal":5,"low":9}.get(payload.priority, 5))
        logger.info(f"[TASK] Queued: {payload.task_type} job_id={job.id} by {token.get('sub')}")
        return {"status": "queued", "task_id": job.id, "task_type": payload.task_type, "priority": payload.priority}
    except Exception as e:
        logger.error(f"[TASK] Queue failed: {e}")
        raise HTTPException(status_code=503, detail="Task queue unavailable. Is Redis/Celery running?")

@app.get("/api/v1/task-status/{task_id}", tags=["Tasks"], summary="Get task status")
async def task_status(task_id: str, token: dict = Depends(verify_token)):
    try:
        from celery.result import AsyncResult
        result = AsyncResult(task_id)
        return {"task_id": task_id, "status": result.status, "result": result.result if result.ready() else None, "failed": result.failed()}
    except Exception as e:
        raise HTTPException(status_code=503, detail="Task broker unavailable")

# ─── Reports & Audit ─────────────────────────────────────────────────────────
@app.get("/api/v1/reports", tags=["Reports"], summary="Threat logs with pagination")
async def get_reports(token: dict = Depends(verify_token), limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0), risk: Optional[str] = Query(None)):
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
            "results": [{"id": l.id, "endpoint": l.endpoint, "source_ip": l.source_ip,
                         "category": l.category, "risk": l.risk, "risk_score": l.risk_score,
                         "details": l.details, "resolved": l.resolved, "timestamp": str(l.timestamp)} for l in logs]
        }
    finally:
        db.close()

@app.get("/api/v1/audit/executions", tags=["Reports"], summary="MCP execution audit log")
async def get_execution_log(token: dict = Depends(require_admin), limit: int = Query(100, ge=1, le=500)):
    from database import SessionLocal, MCPExecutionLog
    db = SessionLocal()
    try:
        logs = db.query(MCPExecutionLog).order_by(MCPExecutionLog.timestamp.desc()).limit(limit).all()
        return {"results": [{"id": l.id, "execution_id": l.execution_id, "tool": l.tool_name, "user": l.user, "status": l.status, "duration_ms": l.duration_ms, "timestamp": str(l.timestamp)} for l in logs]}
    finally:
        db.close()

@app.patch("/api/v1/reports/{log_id}/resolve", tags=["Reports"], summary="Mark threat log as resolved")
async def resolve_threat(log_id: int, token: dict = Depends(verify_token)):
    from database import SessionLocal, ThreatLog
    db = SessionLocal()
    try:
        log = db.query(ThreatLog).filter_by(id=log_id).first()
        if not log: raise HTTPException(status_code=404, detail="Log not found")
        log.resolved = True; log.analyst_notes = f"Resolved by {token.get('sub')} at {datetime.now(timezone.utc).isoformat()}"
        db.commit()
        return {"status": "resolved", "id": log_id}
    finally:
        db.close()

# ─── WebSocket: Real-Time Feed ───────────────────────────────────────────────
@app.websocket("/api/v1/ws/feed")
async def websocket_feed(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        await websocket.send_json({"type": "connected", "message": "CYBERDUDEBIVASH MCP Live Feed", "version": "3.0.0"})
        while True:
            data = await websocket.receive_text()
            await websocket.send_json({"type": "pong", "received": data})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)

# ─── Prometheus Metrics ──────────────────────────────────────────────────────
@app.get("/api/v1/prometheus", tags=["System"], include_in_schema=False)
async def prometheus_metrics(token: dict = Depends(require_admin)):
    from database import get_metrics
    m = get_metrics()
    lines = ["# HELP cyberdudebivash_mcp MCP Server Metrics", "# TYPE cyberdudebivash_mcp counter"]
    for k, v in m.items():
        lines.append(f'cyberdudebivash_mcp{{key="{k}"}} {v}')
    return Response(content="\n".join(lines), media_type="text/plain; version=0.0.4")
