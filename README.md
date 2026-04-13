# CYBERDUDEBIVASH MCP Server v2.0

> **Production-Grade Model Context Protocol Server**  
> © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved

[![Status](https://img.shields.io/badge/status-production-brightgreen)](https://mcp.cyberdudebivash.in)
[![Python](https://img.shields.io/badge/python-3.12-blue)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688)](https://fastapi.tiangolo.com)
[![License](https://img.shields.io/badge/license-proprietary-red)](LICENSE.txt)

---

## 🏗 Architecture

```
┌─────────────────────────────────────────────────────────┐
│                  CYBERDUDEBIVASH MCP Server              │
├──────────────┬──────────────┬───────────────────────────┤
│   Frontend   │   Backend    │      Infrastructure       │
│  Next.js 14  │  FastAPI v2  │  PostgreSQL + Redis        │
│  Port 3000   │  Port 8000   │  Celery Worker Queue       │
└──────────────┴──────────────┴───────────────────────────┘
```

### MCP Tool Registry
| Tool | Description |
|---|---|
| `anomaly_detection` | IsolationForest ML anomaly detection on log data |
| `yara_scan` | YARA rule-based file scanning |
| `threat_intel` | Indicator of compromise (IOC) analysis |
| `soc_triage` | SOC incident triage workflow |
| `pentest` | Authorized pentest task dispatcher |

---

## 🚀 Quick Start

### Prerequisites
- Docker + Docker Compose v2
- Git

### 1. Clone & Configure
```bash
git clone https://github.com/cyberdudebivash/CYBERDUDEBIVASH-MCP-Server.git
cd CYBERDUDEBIVASH-MCP-Server
cp .env.example .env
# Edit .env with your production secrets
```

### 2. Launch
```bash
docker-compose up --build
```

### 3. Verify
```bash
curl http://localhost:8000/api/v1/health
# {"status":"operational","version":"2.0.0"}
```

---

## 📡 API Reference

Base URL: `https://mcp.cyberdudebivash.in` (production) | `http://localhost:8000` (local)

### Authentication
```bash
POST /api/v1/token
Content-Type: application/x-www-form-urlencoded
username=admin&password=<ADMIN_PASSWORD>
```

### MCP Tool Execution
```bash
POST /api/v1/mcp/run
Authorization: Bearer <token>
{"tool": "threat_intel", "args": {"indicator": "evil.tk", "type": "domain"}}
```

### All Endpoints
| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/health` | Server health check |
| POST | `/api/v1/token` | Authenticate → JWT |
| POST | `/api/v1/mcp/run` | Execute any MCP tool |
| POST | `/api/v1/analyze` | ML anomaly detection |
| POST | `/api/v1/yara` | YARA file scan |
| POST | `/api/v1/threats` | Threat intel lookup |
| POST | `/api/v1/deploy-task` | Queue async Celery task |
| GET | `/api/v1/task-status/{id}` | Check task status |
| GET | `/api/v1/reports` | Fetch threat log history |
| GET | `/api/v1/docs` | Swagger UI |

---

## 🖥 CLI Usage

```bash
pip install httpx click
export MCP_SERVER_URL=https://mcp.cyberdudebivash.in
export MCP_USER=admin
export MCP_PASS=<password>

# Health check
python cli/cli.py health

# Anomaly detection
python cli/cli.py analyze --logs "login failed,user root,sudo attempt"

# Threat intel
python cli/cli.py threat --indicator "malicious.tk" --type domain

# YARA scan
python cli/cli.py yara --file /path/to/sample.exe

# Run any MCP tool
python cli/cli.py run soc_triage --args '{"target":"192.168.1.50"}'

# Deploy async task
python cli/cli.py deploy --type soc_triage --target example.com
```

---

## 🧪 Testing

```bash
cd backend
pip install -r requirements.txt
pytest ../tests/ -v --tb=short
```

---

## 🔒 Security

- JWT Bearer token authentication on all endpoints
- API Key header support (`X-API-Key`)
- Rate limiting: 5/min (auth), 30/min (MCP), 20/min (analysis)
- CORS restricted to configured origins
- Non-root Docker container
- Zero hardcoded secrets (all via environment variables)

---

## 🌐 Ecosystem Integration

| Platform | URL | Integration |
|---|---|---|
| Main Site | cyberdudebivash.com | Brand |
| AI Security Hub | cyberdudebivash.in | Threat feeds |
| MCP Server | mcp.cyberdudebivash.in | **This service** |
| Threat Intel | intel.cyberdudebivash.in | IOC lookups |

---

## 📁 Repository Structure

```
CYBERDUDEBIVASH-MCP-Server/
├── backend/
│   ├── app.py              # FastAPI application
│   ├── mcp_engine.py       # MCP tool registry + dispatcher
│   ├── database.py         # SQLAlchemy + Redis layer
│   ├── tasks.py            # Celery async tasks
│   ├── agents/core_agents.py
│   ├── models/anomaly_model.py
│   ├── rules/default.yar   # YARA ruleset
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── app/page.tsx        # Next.js dashboard
│   ├── components/ThreatDashboard.tsx
│   ├── package.json
│   └── Dockerfile
├── cli/cli.py              # CLI operations tool
├── tests/
│   ├── test_mcp.py
│   └── integration/
├── docker-compose.yml
├── .env.example
└── README.md
```
