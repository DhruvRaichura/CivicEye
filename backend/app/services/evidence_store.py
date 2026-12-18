import hashlib
from pathlib import Path
import uuid
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.scan_job import EvidenceObject


def store_scan_report(
    db: Session,
    *,
    scan_job_id: uuid.UUID,
    report_bytes: bytes,
    content_type: str = "application/json",
    storage_dir: Path | None = None,
) -> EvidenceObject:
    """Persist a raw scanner report privately and record its SHA-256 metadata."""
    base_dir = storage_dir or (settings.EVIDENCE_STORAGE_DIR / "reports")
    base_dir.mkdir(parents=True, exist_ok=True)

    sha256 = hashlib.sha256(report_bytes).hexdigest()
    filename = f"{scan_job_id}_{uuid.uuid4().hex[:8]}.json"
    dest = base_dir / filename
    dest.write_bytes(report_bytes)

    storage_key = f"private://reports/{filename}"
    obj = EvidenceObject(
        scan_job_id=scan_job_id,
        storage_key=storage_key,
        sha256=sha256,
        content_type=content_type,
    )
    db.add(obj)
    return obj


def read_scan_report_bytes(
    evidence_obj: EvidenceObject,
    storage_dir: Path | None = None,
) -> bytes:
    """Read raw report bytes from private storage for an authorized caller."""
    base_dir = storage_dir or (settings.EVIDENCE_STORAGE_DIR / "reports")
    filename = evidence_obj.storage_key.removeprefix("private://reports/")
    safe_name = Path(filename).name
    path = base_dir / safe_name
    return path.read_bytes()
