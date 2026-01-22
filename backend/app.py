# backend/app.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# MCP Server v1.0 – Zero-Trust Central Platform

from fastapi import FastAPI, Depends, HTTPException, Security
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel
from typing import Dict, Any
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from jwt import encode, decode, PyJWTError
from datetime import datetime, timedelta
from passlib.context import CryptContext
from sqlalchemy import create_engine, Column, Integer, String, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
import os
from dotenv import load_dotenv
from celery import Celery

load_dotenv()

app = FastAPI(title="CYBERDUDEBIVASH MCP Server v1.0", description="Zero-Trust Cybersecurity Command Center")

# Rate limiting
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, lambda req, exc: {"detail": "Rate limit exceeded"})

# CORS – Zero-trust restricted origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("ALLOWED_ORIGINS", "http://localhost:3000").split(","),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SECRET_KEY = os.getenv("SECRET_KEY", "cyberdudebivash-mcp-secret-2026")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Database
SQLALCHEMY_DATABASE_URL = os.getenv("DB_URL", "postgresql://user:pass@localhost/mcp")
engine = create_engine(SQLALCHEMY_DATABASE_URL)
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

class TaskLog(Base):
    __tablename__ = "task_logs"
    id = Column(Integer, primary_key=True, index=True)
    task_type = Column(String, index=True)
    target = Column(String)
    status = Column(String)
    details = Column(Text)
    timestamp = Column(String, default=str(datetime.utcnow()))

Base.metadata.create_all(bind=engine)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

def verify_token(token: str = Security(oauth2_scheme)):
    try:
        payload = decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

class TaskRequest(BaseModel):
    task_type: str  # soc_triage, pentest, malware_scan, etc.
    target: str
    params: Dict[str, Any] = {}

@app.post("/token")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    # Prod: real user DB check
    if form_data.username != "admin" or form_data.password != "securepass":
        raise HTTPException(401, "Invalid credentials")
    token = encode(
        {"sub": form_data.username, "exp": datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)},
        SECRET_KEY, algorithm=ALGORITHM
    )
    return {"access_token": token, "token_type": "bearer"}

@app.post("/deploy-task")
@limiter.limit("10/minute")
async def deploy_task(request: TaskRequest, token: dict = Depends(verify_token)):
    # Zero-trust: check scopes
    if "tasks:write" not in token.get("scopes", []):
        raise HTTPException(403, "Insufficient permissions")

    # Queue task via Celery
    from tasks import run_task
    job = run_task.delay(request.task_type, request.target, request.params)
    return {"status": "Task queued", "task_id": job.id}

@app.get("/task-status/{task_id}")
def task_status(task_id: str, token: dict = Depends(verify_token)):
    from celery.result import AsyncResult
    result = AsyncResult(task_id)
    return {
        "status": result.status,
        "result": result.result if result.ready() else None
    }