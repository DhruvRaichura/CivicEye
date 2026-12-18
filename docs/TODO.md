# CyberSentinel Work Plan

## Phase 1 --- Local foundation

-   [ ] Install Python 3.12, Node.js 22 LTS, Docker Desktop, Git, and VS
    Code.
-   [ ] Create the repository and agreed folder structure.
-   [ ] Create backend virtual environment and install initial
    requirements.
-   [ ] Create React + TypeScript Vite frontend.
-   [ ] Start PostgreSQL and Redis using Docker Compose, bound to
    localhost.
-   [ ] Configure `.env` and `.env.example`; verify secrets are ignored
    by Git.
-   [ ] Implement FastAPI root and health endpoints.
-   [ ] Verify API-to-PostgreSQL connectivity.
-   [ ] Verify React-to-FastAPI connectivity.
-   [ ] Add initial README and architecture/security docs.
-   [ ] Run a clean local setup and make the initial Git commit.

## Phase 2 --- Target registration and authorization

-   [ ] Define target, owner, authorization, scope, and audit data
    models.
-   [ ] Add Alembic migrations.
-   [ ] Implement target create/list/detail endpoints.
-   [ ] Implement authorization create/detail endpoints.
-   [ ] Store permitted hosts, paths, test types, validity window, rate
    limits, and evidence reference.
-   [ ] Add authorization status and expiry handling.
-   [ ] Implement default-deny authorization checks.
-   [ ] Add tests for expired, missing, revoked, and out-of-scope
    authorization.
-   [ ] Add a UI for target inventory and authorization status.
-   [ ] Keep active scanning disabled until gateway tests pass.

## Phase 3 --- Scanner adapters (authorized lab first)

-   [ ] Build an isolated scanner-worker execution boundary.
-   [ ] Define a common scanner adapter interface.
-   [ ] Integrate OWASP ZAP against a deliberately vulnerable local lab.
-   [ ] Normalize results into a common finding schema.
-   [ ] Preserve raw evidence, tool version, timestamps, and execution
    metadata.
-   [ ] Add scope checks immediately before execution and for redirects.
-   [ ] Test positive and negative authorization cases.

## Phase 4 --- AI analysis and retrieval

-   [ ] Add configurable OpenAI and Ollama provider adapters.
-   [ ] Add trusted security-document retrieval (OWASP, CWE,
    vendor/framework docs).
-   [ ] Define structured agent state and finding schemas.
-   [ ] Add LangGraph analysis workflow with bounded tools.
-   [ ] Add evidence-based validation and confidence labels.
-   [ ] Evaluate hallucination rate, explanation quality, and
    remediation correctness.

## Phase 5 --- Discovery and intelligence

-   [ ] Add passive domain registration/first-seen data sources.
-   [ ] Store `domain_registered_at`, `first_seen_at`, and
    `launch_date_estimate` separately.
-   [ ] Record provenance and confidence for dates and metadata.
-   [ ] Add user-submitted URL intake.
-   [ ] Ensure discovered targets cannot trigger active tests
    automatically.

## Phase 6 --- Reporting and responsible disclosure

-   [ ] Generate PDF/HTML reports.
-   [ ] Add remediation recommendations with references.
-   [ ] Draft disclosure messages for human review.
-   [ ] Track acknowledgement and remediation status.
-   [ ] Add authorized retest workflow and audit trail.

## Phase 7 --- Hardening and deployment

-   [ ] Add authentication, role-based access, and tenant isolation.
-   [ ] Add rate limits, secure headers, and secret management.
-   [ ] Add CI checks and automated tests.
-   [ ] Add metrics, logs, and error monitoring.
-   [ ] Harden containers and worker network egress.
-   [ ] Deploy a staging environment and document operations.

## Current immediate next actions

1.  Finish Phase 1 locally and verify every checklist item.
2.  Record any setup errors and resolve them before adding new
    components.
3.  Start Phase 2 only after the foundation is working.
