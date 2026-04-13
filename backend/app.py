# backend/app.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# MCP Server v2.0 – Production FastAPI Application

from fastapi import FastAPI, Depends, HTTPException, Request, Security, Header
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import Dict, Any, Optional, List
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import jwt
from datetime import datetime, timedelta, timezone
from passlib.context import CryptContext
from loguru import logger
import os
import sys
import uuid
from dotenv import load_dotenv

# ─── Environment ───────────────────────────────────────────────────────────────
load_dotenv()

SECRET_KEY: str = os.getenv("SECRET_KEY", "cyberdudebivash-mcp-secret-change-in-prod-2026")
ALGORITHM: str = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("TOKEN_EXPIRE_MINUTES", "60"))
API_KEY: str = os.getenv("MCP_API_KEY", "cyberdb-api-key-change-me")

# ─── Logging ───────────────────────────────────────────────────────────────────
logger.remove()
logger.add(sys.stdout, format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}", level="INFO")
logger.add("logs/mcp_server.log", rotation="10 MB", retention="30 days", level="DEBUG", enqueue=True)

# ─── FastAPI App ───────────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address)

app = FastAPI(
    title="CYBERDUDEBIVASH MCP Server v2.0",
    description="Zero-Trust Cybersecurity Command Center – Model Context Protocol Engine",
    version="2.0.0",
    docs_url="/api/v1/docs",
    redoc_url="/api/v1/redoc",
    openapi_url="/api/v1/openapi.json",
)

app.state.limiter = limiter

@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Slow down."})

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception on {request.url}: {exc}")
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("ALLOWED_ORIGINS", "http://localhost:3000").split(","),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)

# ─── Auth Helpers ──────────────────────────────────────────────────────────────
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/token")

USERS_DB: Dict[str, str] = {
    "admin": pwd_context.hash(os.getenv("ADMIN_PASSWORD", "CyberSecure@2026!")),
}

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire, "iat": datetime.now(timezone.utc)})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(token: str = Depends(oauth2_scheme)) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token payload")
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

def verify_api_key(x_api_key: str = Header(None)) -> str:
    if x_api_key != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid or missing API key")
    return x_api_key

# ─── Pydantic Schemas ──────────────────────────────────────────────────────────
class TaskRequest(BaseModel):
    task_type: str = Field(..., example="soc_triage", description="Task type: soc_triage | pentest | malware_scan")
    target: str = Field(..., example="example.com")
    params: Dict[str, Any] = Field(default_factory=dict)

class MCPRunRequest(BaseModel):
    tool: str = Field(..., example="anomaly_detection", description="MCP tool name")
    args: Dict[str, Any] = Field(default_factory=dict)

class AnalyzeRequest(BaseModel):
    logs: List[str] = Field(..., example=["log line 1", "log line 2"])

class YaraRequest(BaseModel):
    file_path: str = Field(..., example="/tmp/sample.exe")
    rules_path: str = Field(default="rules/default.yar")

class ThreatRequest(BaseModel):
    indicator: str = Field(..., example="192.168.1.100")
    indicator_type: str = Field(default="ip", example="ip")

# ─── MCP Tool Registry ─────────────────────────────────────────────────────────
from mcp_engine import MCPEngine
mcp = MCPEngine()

# ─── Routes: Auth ──────────────────────────────────────────────────────────────
@app.post("/api/v1/token", tags=["Auth"])
@limiter.limit("5/minute")
async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    hashed = USERS_DB.get(form_data.username)
    if not hashed or not pwd_context.verify(form_data.password, hashed):
        logger.warning(f"Failed login attempt for user: {form_data.username}")
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": form_data.username, "scopes": ["tasks:read", "tasks:write"]})
    logger.info(f"User '{form_data.username}' authenticated successfully")
    return {"access_token": token, "token_type": "bearer"}

# ─── Routes: Health ────────────────────────────────────────────────────────────
@app.get("/api/v1/health", tags=["System"])
async def health_check():
    return {
        "status": "operational",
        "service": "CYBERDUDEBIVASH MCP Server",
        "version": "2.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

@app.get("/", tags=["System"])
async def root():
    return {"message": "CYBERDUDEBIVASH MCP Server v2.0 – Operational", "docs": "/api/v1/docs"}

# ─── Routes: MCP Core ──────────────────────────────────────────────────────────
@app.post("/api/v1/mcp/run", tags=["MCP"])
@limiter.limit("30/minute")
async def mcp_run(request: Request, payload: MCPRunRequest, token: dict = Depends(verify_token)):
    logger.info(f"MCP tool execution: {payload.tool} | user={token.get('sub')}")
    result = mcp.execute(payload.tool, payload.args)
    return {
        "tool": payload.tool,
        "status": "success",
        "execution_id": str(uuid.uuid4()),
        "result": result,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

# ─── Routes: Task Dispatch ─────────────────────────────────────────────────────
@app.post("/api/v1/analyze", tags=["Analysis"])
@limiter.limit("20/minute")
async def run_analyze(request: Request, payload: AnalyzeRequest, token: dict = Depends(verify_token)):
    logger.info(f"Anomaly analysis requested by {token.get('sub')} | log count={len(payload.logs)}")
    result = mcp.execute("anomaly_detection", {"logs": payload.logs})
    return {"status": "success", "result": result, "timestamp": datetime.now(timezone.utc).isoformat()}

@app.post("/api/v1/yara", tags=["YARA"])
@limiter.limit("20/minute")
async def run_yara(request: Request, payload: YaraRequest, token: dict = Depends(verify_token)):
    logger.info(f"YARA scan requested by {token.get('sub')} | target={payload.file_path}")
    result = mcp.execute("yara_scan", {"file_path": payload.file_path, "rules_path": payload.rules_path})
    return {"status": "success", "result": result, "timestamp": datetime.now(timezone.utc).isoformat()}

@app.post("/api/v1/threats", tags=["Threat Intel"])
@limiter.limit("20/minute")
async def run_threat_intel(request: Request, payload: ThreatRequest, token: dict = Depends(verify_token)):
    logger.info(f"Threat intel lookup: {payload.indicator} ({payload.indicator_type})")
    result = mcp.execute("threat_intel", {"indicator": payload.indicator, "type": payload.indicator_type})
    return {"status": "success", "result": result, "timestamp": datetime.now(timezone.utc).isoformat()}

# ─── Routes: Legacy Deploy Task ────────────────────────────────────────────────
@app.post("/api/v1/deploy-task", tags=["Tasks"])
@limiter.limit("10/minute")
async def deploy_task(request: Request, payload: TaskRequest, token: dict = Depends(verify_token)):
    if "tasks:write" not in token.get("scopes", []):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    from tasks import run_task
    job = run_task.delay(payload.task_type, payload.target, payload.params)
    logger.info(f"Task queued: {payload.task_type} | job_id={job.id}")
    return {"status": "Task queued", "task_id": job.id, "task_type": payload.task_type}

@app.get("/api/v1/task-status/{task_id}", tags=["Tasks"])
async def task_status(task_id: str, token: dict = Depends(verify_token)):
    from celery.result import AsyncResult
    result = AsyncResult(task_id)
    return {
        "task_id": task_id,
        "status": result.status,
        "result": result.result if result.ready() else None,
    }

# ─── Routes: Reports ───────────────────────────────────────────────────────────
@app.get("/api/v1/reports", tags=["Reports"])
async def get_reports(token: dict = Depends(verify_token)):
    from database import SessionLocal, ThreatLog
    db = SessionLocal()
    try:
        logs = db.query(ThreatLog).order_by(ThreatLog.timestamp.desc()).limit(100).all()
        return [
            {"id": l.id, "endpoint": l.endpoint, "category": l.category,
             "risk": l.risk, "details": l.details, "timestamp": str(l.timestamp)}
            for l in logs
        ]
    finally:
        db.close()
