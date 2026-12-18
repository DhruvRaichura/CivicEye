# CyberSentinel

CyberSentinel is an AI-powered website security assessment and vulnerability intelligence platform combining automated security tools, multi-agent AI workflows, evidence-backed vulnerability analysis, remediation recommendations and responsible disclosure management. Built with Python, FastAPI, React, PostgreSQL, LangGraph, hybrid AI models and Docker.

## Core Design Principle: Authorization-First

Discovering a public website never grants permission to actively test it. Active assessment is restricted to:

- **Lab Mode**: Intentionally vulnerable applications owned by you (such as OWASP Juice Shop) in isolated local or private lab environments.
- **Authorized Assessment Mode**: External websites with documented, verified owner authorization, enforcing target allowlists, permitted paths, scan profiles, request limits, and authorization expiry.

## Phase 1 Foundation Stack

- **Frontend**: React, TypeScript, Vite, Axios, React Router, Lucide Icons
- **Backend**: Python 3.12, FastAPI, SQLAlchemy, Pydantic Settings, Alembic
- **Data & Messaging**: PostgreSQL 17, Redis 7
- **Infrastructure**: Docker & Docker Compose

## Repository Structure

```text
CyberSentinel/
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── api/
│   │   ├── core/
│   │   │   ├── config.py
│   │   │   └── security.py
│   │   ├── database/
│   │   │   ├── connection.py
│   │   │   └── base.py
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── services/
│   │   └── agents/
│   ├── tests/
│   ├── alembic/
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── layouts/
│   │   ├── services/
│   │   ├── hooks/
│   │   ├── types/
│   │   ├── App.tsx
│   │   └── main.tsx
│   ├── public/
│   └── package.json
├── infrastructure/
│   └── docker/
├── docs/
│   ├── architecture.md
│   └── security-policy.md
├── docker-compose.yml
├── .env.example
├── .gitignore
└── README.md
```

## Local Development Setup (Windows PowerShell)

### 1. Prerequisites

- Python 3.12
- Node.js 22 LTS and npm
- Docker Desktop with Docker Compose
- Git

### 2. Environment Configuration

Copy `.env.example` to `.env` and set a strong unique `DB_PASSWORD` (keeping `DATABASE_URL` synchronized):

```powershell
Copy-Item .env.example .env
```

### 3. Start PostgreSQL and Redis

```powershell
docker compose up -d
docker compose ps
```

### 4. Backend Setup (FastAPI)

```powershell
cd backend
py -3.12 -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:PYTHONPATH = "."
fastapi dev app/main.py
```

Verify the API at `http://127.0.0.1:8000/docs` and `http://127.0.0.1:8000/health`:

```json
{
  "api": "healthy",
  "database": "connected"
}
```

### 5. Frontend Setup (React + TypeScript)

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` to verify frontend-to-backend connectivity and database health status.

## Documentation

- [Architecture](docs/architecture.md)
- [Security Policy](docs/security-policy.md)
- [Agent Instructions](docs/AGENT.md)
- [Project Context](docs/CONTEXT.md)
- [Coding Conventions](docs/CONVENTIONS.md)
- [Architecture Decisions](docs/DECISIONS.md)
- [Technology Stack](docs/STACK.md)
- [Work Plan](docs/TODO.md)
