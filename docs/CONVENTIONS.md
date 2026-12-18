# CyberSentinel Coding Conventions

## General

-   Use clear, descriptive names; avoid unexplained abbreviations.
-   Keep functions focused and modules cohesive.
-   Prefer explicit types and predictable return values.
-   Handle errors deliberately; do not silently swallow exceptions.
-   Never log passwords, API keys, tokens, authorization documents, or
    sensitive evidence.

## Python / FastAPI

-   Use Python 3.12 and type hints for public functions.
-   Use `snake_case` for modules, functions, and variables; `PascalCase`
    for classes.
-   Keep route handlers thin. Put business rules in `services/`.
-   Put configuration in `app/core/config.py`; read secrets from
    environment variables.
-   Validate external input with Pydantic schemas.
-   Use dependency injection for database sessions and authenticated
    principals.
-   Use SQLAlchemy models for persistence and Alembic for migrations.
-   Use `pytest` for tests. Name test files `test_*.py`.
-   Prefer structured application logging and avoid returning internal
    exception details to clients.

## TypeScript / React

-   Use TypeScript; avoid `any` unless there is a documented reason.
-   Use `PascalCase` for React components and `camelCase` for
    variables/functions.
-   Keep API calls in `src/services/`, not scattered across UI
    components.
-   Keep reusable UI in `src/components/`; route-level screens in
    `src/pages/`.
-   Handle loading, empty, success, and error states.
-   Do not store secrets in frontend code or Vite environment variables
    prefixed for browser exposure.

## API

-   Prefix application endpoints with `/api/v1`.
-   Use nouns for resources and standard HTTP methods.
-   Return consistent response shapes and meaningful HTTP status codes.
-   Validate identifiers, scope, and ownership server-side; never trust
    frontend checks.
-   Document endpoints and security-relevant behavior.

## Database

-   Use UUID primary keys for externally referenced records unless a
    reason dictates otherwise.
-   Store timestamps in UTC; serialize as ISO 8601.
-   Preserve historical authorization and scan records; do not overwrite
    audit history.
-   Add indexes for common lookup and relationship fields.
-   Use migrations for every schema change.

## Security and authorization

-   Default to deny when authorization is missing, expired, ambiguous,
    or unverifiable.
-   Bind each scan job to the exact authorization record used.
-   Re-check authorization immediately before execution, not only when a
    job is created.
-   Validate redirects and every resolved destination against scope.
-   Record actor, action, target, timestamp, outcome, and
    correlation/job ID for sensitive operations.
-   Keep active testing disabled until the authorization gateway is
    implemented and tested.

## Git

-   Use short imperative commit messages,
    e.g. `feat: add target registration`.
-   Suggested branches: `main`, `develop`, `feat/<short-name>`,
    `fix/<short-name>`.
-   Keep `.env`, credentials, private reports, scan artifacts, and local
    databases out of version control.
-   Update docs when architecture, setup, or security behavior changes.
