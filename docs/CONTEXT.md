# CyberSentinel Project Context

## One-line description

CyberSentinel is an AI-assisted website security assessment and
vulnerability-intelligence platform that combines established security
tools, evidence-grounded AI analysis, remediation guidance, reporting,
and responsible disclosure management.

## Problem and product workflow

The platform aims to help authorized website owners understand their
security posture and prioritize fixes. Its intended workflow is: 1.
Discover domain metadata passively or accept a user-submitted URL. 2.
Record target ownership and explicit authorization. 3. Define exact
permitted hosts, paths, test types, time windows, and limits. 4. Run
approved security tools only within that scope. 5. Normalize,
deduplicate, and validate tool findings. 6. Use AI to correlate
evidence, explain risk, and suggest framework-specific fixes. 7.
Generate reports and draft responsible-disclosure communications. 8.
Require human approval before external disclosure or remediation
actions. 9. Track remediation and authorized retesting.

## Important date semantics

Domain registration date is not the same as website launch date. Store
`domain_registered_at`, `first_seen_at`, and `launch_date_estimate` as
separate fields, with source provenance and confidence.

## Differentiation

A multi-agent scanner alone is not a defensible differentiator.
Potential product strengths include: - Passive intelligence about newly
registered or newly observed domains. - Evidence correlation and
prioritization across tools. - Framework-specific, reference-grounded
remediation. - Security posture history and remediation verification. -
Responsible disclosure workflow with human approval. -
Developer-oriented integrations and actionable reports.

## Competitive landscape to consider

Examples previously identified for ongoing comparison: Invicti, Burp
Suite, Intruder, StackHawk, and ProjectDiscovery Nuclei. Revisit current
capabilities before making market claims. Do not claim CyberSentinel is
unique merely because it uses agents.

## User/project constraints

-   This is the user's first major placement project.
-   The user is comfortable with FastAPI, React, and databases, and has
    Python basics and some ML experience.
-   Development environment examples should assume Windows and
    PowerShell unless the user says otherwise.
-   Explain implementation in practical, beginner-friendly steps without
    hiding important engineering concepts.
-   LLM strategy: hybrid OpenAI API + local models.
-   Target intake: passive discovery + user-submitted URLs.
-   Testing: owned vulnerable lab + external targets only with explicit
    authorization.

## Delivery approach

Build in phases: local foundation; target and authorization management;
safe scanner integration; AI analysis and retrieval; passive discovery;
reporting/disclosure; hardening and deployment. Avoid premature
Kubernetes or unnecessary infrastructure.
