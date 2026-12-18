# CyberSentinel Architecture

## Overview

CyberSentinel is structured as a modular monorepo separating the web dashboard (`frontend/`), REST API and orchestration services (`backend/`), infrastructure definitions (`infrastructure/`, `docker-compose.yml`), and engineering documentation (`docs/`).

## Phase 1 Foundation Architecture

```text
React + TypeScript (Vite :5173)
        │  Axios HTTP
        ▼
FastAPI Backend (:8000)
        │
        ├──► PostgreSQL 17 (127.0.0.1:5432)  [Source of truth]
        └──► Redis 7       (127.0.0.1:6379)  [Cache / broker]
```

### Architectural Boundaries

- **Frontend (`frontend/`)**: React + TypeScript application communicating with FastAPI over versioned HTTP APIs. API clients live in `src/services/`.
- **Backend (`backend/app/`)**:
  - `api/`: Thin route handlers and endpoint definitions.
  - `core/`: Application settings (`config.py`) and security helpers (`security.py`).
  - `database/`: SQLAlchemy engine/session management (`connection.py`) and declarative base (`base.py`).
  - `models/`: SQLAlchemy ORM persistence models.
  - `schemas/`: Pydantic request/response validation schemas.
  - `services/`: Business rules, authorization gateway, and provider abstractions.
  - `agents/`: Stateful LangGraph workflow definitions (introduced in later phases).
- **PostgreSQL**: Source of truth for users, targets, authorizations, scan jobs, findings, evidence, remediations, reports, and audit logs. Managed via Alembic migrations in Phase 2+.
- **Redis**: Infrastructure cache and Celery message broker.

## Initial Conceptual Data Model (Planned for Phase 2+)

| Table | Key Fields / Purpose |
| --- | --- |
| `users` | `id`, `email`, `password_hash`, `role` |
| `targets` | `id`, `domain`, `first_seen_at`, `status` (plus `domain_registered_at`, `launch_date_estimate` with provenance) |
| `authorizations` | `target_id`, `owner_id`, `scope`, `valid_from`, `valid_until`, `status` |
| `scan_jobs` | `target_id`, `authorization_id`, `status`, `created_at`, `completed_at` |
| `findings` | `scan_id`, `title`, `category`, `severity`, `confidence` |
| `evidence` | `finding_id`, `evidence_type`, `storage_reference` |
| `remediations` | `finding_id`, `recommendation`, `references` |
| `reports` | `scan_id`, `report_path`, `created_at` |
| `audit_logs` | `user_id`, `action`, `timestamp` |

### Data Model Invariants

1. A target can have multiple authorization records over time.
2. Authorization records must expire and retain their scope.
3. Every scan job must reference the exact authorization under which it was created.
4. Findings must retain tool evidence and confidence, never just an AI-generated title/severity.
5. Reports preserve assessment history.
6. Audit logs record security-sensitive actions in an append-only manner.

## Hybrid AI Direction (Phase 4+)

- **OpenAI API**: Complex vulnerability explanations, cross-finding correlation, remediation drafting, and reporting.
- **Ollama / Local Models**: Local classification, basic summarization, and privacy-sensitive processing.
- **LangGraph**: Stateful multi-agent workflows, retries, conditional branching, and human-in-the-loop approval checkpoints.
- **Qdrant or pgvector**: Retrieval-augmented generation (RAG) over trusted OWASP, CWE, and framework documentation.
