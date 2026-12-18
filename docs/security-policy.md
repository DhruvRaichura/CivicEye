# CyberSentinel Security & Authorization Policy

## Core Principle: Authorization-First

CyberSentinel operates under a strict **default-deny** security model. Passive domain discovery, public DNS records, WHOIS metadata, or a publicly accessible website **never** grant permission to run active security testing.

## Operating Modes

1. **Lab Mode**:
   - Restricted to isolated local or private lab environments intentionally deployed for testing (e.g., OWASP Juice Shop).
2. **Authorized Assessment Mode**:
   - Restricted to targets with documented, current, and verified owner authorization.
   - Enforces target allowlists, permitted hostnames/paths, permitted test types, scan profiles, request rate limits, timeouts, and authorization expiry.

## Non-Negotiable Security Guardrails

1. **Explicit Authorization Required**: Active testing is prohibited unless a valid, non-expired authorization record covers the exact target and test type.
2. **Revalidation Before Execution**: Authorization must be verified both at job creation and immediately before active scanner execution.
3. **Strict Scope & Redirect Enforcement**: Reject redirects, discovered subdomains, IPs, or endpoints that leave the approved authorization scope unless separately authorized.
4. **Isolated Scanner Execution**: Run security tools inside isolated containers with restricted network egress, non-root users, and strict CPU/memory/time limits.
5. **Constrained AI Access**: LLMs must never receive unrestricted shell, network, or scanner access. All model invocations must use narrow, validated tools and treat external target content as untrusted data.
6. **Human Approval Gate**: Require explicit human approval before sending responsible-disclosure communications or applying remediation changes.
7. **Evidence & Artifact Protection**: Protect authorization evidence, scan artifacts, and reports with access controls and retention policies.
8. **Immutable Audit Trail**: Keep append-only audit records capturing actor, action, target, timestamp, outcome, and correlation/job ID for all authorization changes and assessment actions.
9. **Secrets Hygiene**: Never commit `.env` files, API keys, database passwords, private keys, tokens, or sensitive authorization documents to version control.
