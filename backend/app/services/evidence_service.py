import hashlib
from pathlib import Path
import uuid
from fastapi import HTTPException, status
from app.core.config import settings

MAX_EVIDENCE_BYTES = 10 * 1024 * 1024  # 10 MB
ALLOWED_EVIDENCE_EXTENSIONS = {
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".txt",
    ".md",
    ".json",
    ".eml",
    ".docx",
}


def store_evidence_file(
    file_bytes: bytes,
    original_filename: str,
    storage_dir: Path | None = None,
) -> tuple[str, str, str]:
    """
    Validate and store an authorization evidence file in private storage.

    Returns (evidence_ref, safe_filename, sha256_hex).
    """
    if not file_bytes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Evidence file must not be empty.",
        )
    if len(file_bytes) > MAX_EVIDENCE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Evidence file exceeds maximum size of 10 MB.",
        )

    safe_name = Path(original_filename or "evidence.txt").name
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EVIDENCE_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unsupported evidence file extension '{ext}'.",
        )

    checksum = hashlib.sha256(file_bytes).hexdigest()
    object_id = uuid.uuid4()
    stored_filename = f"{object_id}{ext}"

    target_dir = storage_dir or settings.EVIDENCE_STORAGE_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    dest_path = target_dir / stored_filename
    dest_path.write_bytes(file_bytes)

    evidence_ref = f"evidence://{stored_filename}"
    return evidence_ref, safe_name, checksum
