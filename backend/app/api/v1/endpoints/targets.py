import uuid
from fastapi import APIRouter, Depends, File, Form, Query, UploadFile, status
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database.connection import get_db
from app.models.enums import TargetStatus
from app.models.user import User
from app.schemas.authorization import (
    AuthorizationCreate,
    AuthorizationListResponse,
    AuthorizationRead,
    PolicyCheckRequest,
    PolicyDecisionRead,
)
from app.schemas.target import TargetCreate, TargetListResponse, TargetRead
from app.services import authorization_service, target_service

router = APIRouter()


@router.post("", response_model=TargetRead, status_code=status.HTTP_201_CREATED)
def create_target(
    payload: TargetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Register a target asset. Registration never grants authorization to scan."""
    return target_service.create_target(db, current_user, payload)


@router.get("", response_model=TargetListResponse)
def list_targets(
    search: str | None = Query(default=None, max_length=120),
    status_filter: TargetStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List targets visible to the authenticated user."""
    items, total = target_service.list_targets(
        db,
        current_user,
        search=search,
        status_filter=status_filter,
        limit=limit,
        offset=offset,
    )
    return TargetListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/{target_id}", response_model=TargetRead)
def get_target(
    target_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get target details if visible to the authenticated user."""
    target = target_service.get_target_for_user(db, target_id, current_user)
    return target_service.to_target_read(target)


@router.post("/{target_id}/archive", response_model=TargetRead)
def archive_target(
    target_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Archive a target."""
    return target_service.archive_target(db, target_id, current_user)


@router.post("/{target_id}/policy-check", response_model=PolicyDecisionRead)
def check_target_policy(
    target_id: uuid.UUID,
    payload: PolicyCheckRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Evaluate default-deny authorization policy for a target URL and test type."""
    decision = authorization_service.evaluate_target_policy(
        db,
        target_id=target_id,
        current_user=current_user,
        requested_url=payload.requested_url,
        requested_test_type=payload.requested_test_type,
    )
    return PolicyDecisionRead(allowed=decision.allowed, reason=decision.reason)


@router.post(
    "/{target_id}/authorizations",
    response_model=AuthorizationRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_target_authorization(
    target_id: uuid.UUID,
    payload: str = Form(...),
    evidence_file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Submit an authorization record with controlled evidence upload."""
    try:
        parsed_payload = AuthorizationCreate.model_validate_json(payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors()) from exc

    file_bytes = await evidence_file.read()
    return authorization_service.create_authorization(
        db,
        target_id=target_id,
        current_user=current_user,
        payload=parsed_payload,
        evidence_bytes=file_bytes,
        evidence_filename=evidence_file.filename or "evidence.txt",
    )


@router.get("/{target_id}/authorizations", response_model=AuthorizationListResponse)
def list_target_authorizations(
    target_id: uuid.UUID,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List authorization history for a target."""
    items, total = authorization_service.list_authorizations_for_target(
        db,
        target_id=target_id,
        current_user=current_user,
        limit=limit,
        offset=offset,
    )
    return AuthorizationListResponse(items=items, total=total, limit=limit, offset=offset)
