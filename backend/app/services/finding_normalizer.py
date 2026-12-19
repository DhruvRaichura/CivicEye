import hashlib
import html
import re
from urllib.parse import urlsplit, urlunsplit
import uuid
from sqlalchemy.orm import Session

from app.models.enums import (
    FindingConfidence,
    FindingReviewStatus,
    FindingSeverity,
)
from app.models.finding import Finding

SEVERITY_MAP: dict[str, FindingSeverity] = {
    "0": FindingSeverity.info,
    "info": FindingSeverity.info,
    "informational": FindingSeverity.info,
    "1": FindingSeverity.low,
    "low": FindingSeverity.low,
    "2": FindingSeverity.medium,
    "medium": FindingSeverity.medium,
    "3": FindingSeverity.high,
    "high": FindingSeverity.high,
    "4": FindingSeverity.critical,
    "critical": FindingSeverity.critical,
}

CONFIDENCE_MAP: dict[str, FindingConfidence] = {
    "0": FindingConfidence.false_positive,
    "false positive": FindingConfidence.false_positive,
    "false_positive": FindingConfidence.false_positive,
    "1": FindingConfidence.low,
    "low": FindingConfidence.low,
    "2": FindingConfidence.medium,
    "medium": FindingConfidence.medium,
    "3": FindingConfidence.high,
    "high": FindingConfidence.high,
    "4": FindingConfidence.confirmed,
    "confirmed": FindingConfidence.confirmed,
}

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s\r\n]+"),
    re.compile(r"(?i)((?:set-)?cookie\s*:\s*)[^\r\n]+"),
    re.compile(r"(?i)(api[_-]?key\s*[=:]\s*)[^\s&\"']+"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
]


def sanitize_text(raw: str, max_length: int = 2000) -> str:
    """Strip HTML tags and redact common secrets/cookies/JWTs before UI storage."""
    if not raw:
        return ""
    stripped = _HTML_TAG_RE.sub(" ", html.unescape(raw))
    for pattern in _SECRET_PATTERNS:
        if pattern.groups:
            stripped = pattern.sub(r"\1[REDACTED]", stripped)
        else:
            stripped = pattern.sub("[REDACTED_JWT]", stripped)
    collapsed = " ".join(stripped.split())
    return collapsed[:max_length]


def normalize_url_for_fingerprint(raw_url: str) -> str:
    """Normalize URL scheme, host, and path for stable deduplication."""
    parsed = urlsplit(raw_url.strip())
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, "", ""))


def compute_finding_fingerprint(
    *,
    scanner: str,
    scanner_alert_id: str,
    affected_url: str,
    param: str = "",
) -> str:
    """Compute a stable SHA-256 fingerprint for deduplicating alerts."""
    norm_url = normalize_url_for_fingerprint(affected_url)
    canonical = f"{scanner.lower()}|{scanner_alert_id}|{norm_url}|{param.strip().lower()}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def normalize_zap_alerts(
    db: Session,
    *,
    scan_job_id: uuid.UUID,
    alerts: list[dict],
    evidence_ref: str | None = None,
) -> list[Finding]:
    """Normalize and deduplicate raw ZAP alerts into Finding rows."""
    seen_fingerprints: set[str] = set()
    created: list[Finding] = []

    for alert in alerts:
        alert_id = str(alert.get("pluginId") or alert.get("alertRef") or "unknown")
        title = sanitize_text(str(alert.get("name") or alert.get("alert") or "Untitled Alert"), 255)
        raw_url = str(alert.get("url") or "")
        param = str(alert.get("param") or "")

        fingerprint = compute_finding_fingerprint(
            scanner="owasp_zap",
            scanner_alert_id=alert_id,
            affected_url=raw_url,
            param=param,
        )
        if fingerprint in seen_fingerprints:
            continue
        seen_fingerprints.add(fingerprint)

        risk_key = str(alert.get("riskcode") or alert.get("risk") or "0").strip().lower()
        conf_key = str(alert.get("confidence") or "low").strip().lower()

        severity = SEVERITY_MAP.get(risk_key, FindingSeverity.info)
        confidence = CONFIDENCE_MAP.get(conf_key, FindingConfidence.low)

        cwe_ids: list[str] = []
        raw_cwe = str(alert.get("cweid") or "").strip()
        if raw_cwe.isdigit() and int(raw_cwe) > 0:
            cwe_ids.append(f"CWE-{int(raw_cwe)}")

        finding = Finding(
            scan_job_id=scan_job_id,
            scanner="owasp_zap",
            scanner_alert_id=alert_id,
            title=title,
            description=sanitize_text(str(alert.get("desc") or "")),
            severity=severity,
            confidence=confidence,
            affected_url=raw_url,
            evidence_summary=sanitize_text(str(alert.get("evidence") or ""), 1000),
            evidence_ref=evidence_ref,
            fingerprint=fingerprint,
            review_status=FindingReviewStatus.needs_review,
            cwe_ids=cwe_ids,
        )
        db.add(finding)
        created.append(finding)

    return created
