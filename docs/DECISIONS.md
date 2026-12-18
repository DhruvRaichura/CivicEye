# CyberSentinel Architecture Decision Record

This file records current project decisions. Update it when a decision
changes; do not silently rewrite historical rationale.

## DEC-001 --- Hybrid AI providers

**Status:** Accepted

Use both the OpenAI API and local models (initially via Ollama). Put
provider selection behind a service abstraction. Use cloud models where
their reasoning quality is valuable and local models where privacy,
cost, or offline operation makes sense. Do not make model choice a
hard-coded dependency.

## DEC-002 --- Authorized testing only

**Status:** Accepted

Active testing is limited to owned labs and external websites with
explicit, documented authorization. Public discovery is intelligence
gathering only and never grants permission to scan.

## DEC-003 --- Dual target intake

**Status:** Accepted

Support user-submitted URLs and passive discovery of recently registered
or observed domains. Discovered targets remain inactive until an owner
authorization and scope are recorded and verified.

## DEC-004 --- Initial application stack

**Status:** Accepted

Use React + TypeScript, FastAPI, PostgreSQL, SQLAlchemy, Alembic, Redis,
and Docker Compose for the initial foundation.

## DEC-005 --- Agent orchestration and job execution

**Status:** Proposed

Use LangGraph for stateful agent workflows and human approval
checkpoints. Use Celery + Redis for background execution and scheduling.
Keep these responsibilities separate.

## DEC-006 --- Scanner integration strategy

**Status:** Proposed

Integrate established tools through isolated adapters rather than
writing a vulnerability scanner from scratch. Initial candidates: OWASP
ZAP, Semgrep, Trivy, Gitleaks, and carefully scoped Nuclei use.

## DEC-007 --- Evidence-first findings

**Status:** Accepted

An AI-generated statement is not a vulnerability finding by itself.
Store tool evidence, validation status, confidence, timestamps, and
provenance. Clearly label suspected versus confirmed findings.

## DEC-008 --- Human approval for external actions

**Status:** Accepted

Require a human to approve disclosure messages and remediation actions
before they are sent or applied.

## DEC-009 --- Phased delivery

**Status:** Accepted

Build the foundation first, then target/authorization management,
scanner adapters, AI analysis, discovery, reporting, and deployment. Do
not add all planned dependencies in Phase 1.

## Future decisions to record

-   Authentication and identity provider
-   Authorization evidence verification process
-   Tenant isolation model
-   Report storage and retention
-   Model routing and evaluation policy
-   Deployment provider and secrets management
-   Supported vulnerability categories and acceptance criteria
