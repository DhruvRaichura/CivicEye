import hashlib
import json
import re
from urllib.parse import urlsplit

from app.models.finding import Finding


def _norm(value: str | None) -> str:
    return re.sub(r"\s+", " ", (value or "").strip().lower())


def compute_candidate_fingerprint(
    finding: Finding, *, target_domain: str = ""
) -> str:
    """
    Compute a versioned SHA-256 candidate identity fingerprint.

    Excludes scan_job_id and evidence_ref so repeat observations across scans
    group together without deleting source evidence.
    """
    parsed = urlsplit(finding.affected_url or "")
    target_host = parsed.hostname or target_domain
    path = parsed.path or "/"

    payload = {
        "target": _norm(target_host),
        "path": _norm(path),
        "title": _norm(finding.title),
        "cves": sorted({_norm(x) for x in (finding.cve_ids or [])}),
        "cwes": sorted({_norm(x) for x in (finding.cwe_ids or [])}),
        "scanner_alert": _norm(finding.scanner_alert_id or finding.scanner),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
