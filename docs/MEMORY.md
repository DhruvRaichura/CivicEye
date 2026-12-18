# CyberSentinel Working Memory

This file is a concise, editable project handoff. Keep durable project
facts and current progress here; do not store credentials, API keys,
passwords, private authorization documents, or sensitive customer data.

## Confirmed decisions

-   Project name: CyberSentinel.
-   Product: AI-assisted website security assessment and vulnerability
    intelligence.
-   AI: hybrid OpenAI API + local models.
-   Intake: passive discovery of recently registered/observed domains
    and user-submitted URLs.
-   Testing: owned lab and external websites only with explicit
    documented authorization.
-   Stack foundation: React + TypeScript, FastAPI, PostgreSQL,
    SQLAlchemy, Alembic, Redis, Docker Compose.
-   Development examples: Windows/PowerShell.
-   User is comfortable with FastAPI, React, and databases; has Python
    basics and some ML experience.

## Safety invariants

-   Discovery never authorizes scanning.
-   Default deny when authorization is absent, expired, revoked,
    ambiguous, or outside scope.
-   Every scan job must reference the exact authorization used.
-   Revalidate authorization immediately before active execution.
-   Reject out-of-scope redirects and destinations.
-   Keep scanner workers isolated and restricted.
-   AI tools must be bounded; no unrestricted shell or network access.
-   Human approval is required before sending disclosure or applying
    remediation.

## Current project phase

Phase 1 --- local development foundation.

## Phase 1 expected deliverables

-   React + TypeScript frontend.
-   FastAPI backend.
-   PostgreSQL and Redis running locally through Docker Compose.
-   API health endpoint with database connectivity.
-   `.env` excluded from Git.
-   Initial project structure, README, and Git commit.

## Phase 1 implementation notes

-   Python 3.12 and Node.js 22 LTS.
-   PostgreSQL 17 Alpine and Redis 7 Alpine in Compose.
-   Backend requirements initially include FastAPI, SQLAlchemy, psycopg,
    Alembic, pydantic-settings, python-dotenv, HTTPX, email-validator,
    PyJWT, and pwdlib\[argon2\].
-   Start FastAPI from `backend` with `PYTHONPATH=.` and
    `fastapi dev app/main.py`.
-   Start Vite frontend from `frontend` with `npm run dev`.
-   Local URLs: API `http://127.0.0.1:8000`, docs
    `http://127.0.0.1:8000/docs`, frontend `http://localhost:5173`.
-   Do not add LangGraph, OpenAI, Celery, Qdrant, or scanner libraries
    until their implementation phase.

## Known next phase

Phase 2: target registration and authorization management. Implement
target inventory, authorization records, scope, validity, evidence
reference, expiry, and audit trail. Keep active scanning disabled until
authorization enforcement is implemented and tested.

## Update this file when

-   A phase is completed.
-   A technology or architecture decision changes.
-   A blocker or important implementation detail is discovered.
-   The user confirms a setup step has actually succeeded.

## Last-known status

The Phase 1 guide PDF was generated, but the user has not yet confirmed
that the local setup commands have been executed successfully. Do not
assume the application is running.
