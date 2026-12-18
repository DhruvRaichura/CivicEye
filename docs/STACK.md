# CyberSentinel Technology Stack

## Current foundation (Phase 1)

  -----------------------------------------------------------------------
  Layer                   Choice                  Purpose
  ----------------------- ----------------------- -----------------------
  Frontend                React + TypeScript +    Web dashboard
                          Vite                    

  UI                      Tailwind CSS,           Consistent interface
                          shadcn/ui, Lucide       

  Backend                 Python 3.12 + FastAPI   REST API

  Validation              Pydantic                Request/response
                                                  validation

  ORM                     SQLAlchemy              Database access

  Database                PostgreSQL              Persistent application
                                                  data

  Migrations              Alembic                 Versioned schema
                                                  changes

  Cache/broker            Redis                   Queue and cache
                                                  infrastructure

  Local environment       Docker Compose          Repeatable local
                                                  services

  HTTP client             Axios (frontend), HTTPX API and service
                          (backend)               requests
  -----------------------------------------------------------------------

## Planned capabilities

  -----------------------------------------------------------------------------
  Layer                         Candidate               Responsibility
  ----------------------------- ----------------------- -----------------------
  Background jobs               Celery + Redis          Long-running scans,
                                                        reports, scheduled work

  Agent orchestration           LangGraph               Stateful multi-step AI
                                                        workflows and approvals

  Cloud model                   OpenAI API              Complex reasoning,
                                                        correlation, report
                                                        drafting

  Local model runtime           Ollama                  Local/private inference
                                                        where suitable

  Retrieval                     pgvector or Qdrant      Search trusted security
                                                        guidance

  DAST                          OWASP ZAP               Dynamic web application
                                                        testing

  SAST                          Semgrep                 Authorized source-code
                                                        analysis

  Container/dependency/config   Trivy                   Images, dependencies,
  scan                                                  filesystem and
                                                        configuration

  Secret detection              Gitleaks                Authorized repository
                                                        secret scanning

  Template-based checks         Nuclei                  Only against explicitly
                                                        authorized scope

  Testing                       Pytest, Vitest, React   Automated tests
                                Testing Library         

  CI/CD                         GitHub Actions          Build, test, quality
                                                        gates

  Observability                 Prometheus, Grafana,    Metrics and error
                                Sentry                  monitoring

  Deployment                    Docker; cloud           Initial deployment;
                                VM/container service    scale later if
                                                        justified
  -----------------------------------------------------------------------------

## Architecture boundaries

-   React communicates with FastAPI over versioned HTTP APIs.
-   FastAPI owns authentication, authorization records, business rules,
    and persistence.
-   PostgreSQL is the source of truth for targets, authorization, jobs,
    findings, evidence, reports, and audit events.
-   Redis is infrastructure, not the source of truth.
-   Celery workers execute queued tasks.
-   Scanner adapters wrap tools behind narrow interfaces.
-   LangGraph coordinates analysis workflows; it does not bypass
    authorization controls.
-   Model providers are accessed through a common service interface.

## Stack decision principles

-   Prefer mature, documented tools over building scanners from scratch.
-   Add dependencies only when a phase needs them.
-   Start with Docker Compose; do not introduce Kubernetes until
    operational scale requires it.
-   Keep cloud and local model selection configurable.
-   Record tool and model versions to make results reproducible.
