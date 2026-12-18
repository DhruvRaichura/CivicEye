import uuid
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.security import get_current_user, require_reviewer
from app.database.connection import get_db
from app.models.user import User
from app.schemas.authorization import (
    AuthorizationRead,
    AuthorizationReview,
    AuthorizationRevoke,
)
from app.services import authorization_service

router = APIRouter()


@router.get("/{authorization_id}", response_model=AuthorizationRead)
def get_authorization(
    authorization_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get authorization details if visible to the authenticated user."""
    return authorization_service.get_authorization_for_user(
        db, authorization_id, current_user
    )


@router.post("/{authorization_id}/approve", response_model=AuthorizationRead)
def approve_authorization(
    authorization_id: uuid.UUID,
    payload: AuthorizationReview | None = None,
    db: Session = Depends(get_db),
    reviewer_user: User = Depends(require_reviewer),
):
    """Approve a pending authorization (reviewer/admin only)."""
    return authorization_service.approve_authorization(
        db,
        authorization_id=authorization_id,
        reviewer_user=reviewer_user,
        review_notes=payload.review_notes if payload else None,
    )


@router.post("/{authorization_id}/reject", response_model=AuthorizationRead)
def reject_authorization(
    authorization_id: uuid.UUID,
    payload: AuthorizationReview | None = None,
    db: Session = Depends(get_db),
    reviewer_user: User = Depends(require_reviewer),
):
    """Reject a pending authorization (reviewer/admin only)."""
    return authorization_service.reject_authorization(
        db,
        authorization_id=authorization_id,
        reviewer_user=reviewer_user,
        review_notes=payload.review_notes if payload else None,
    )


@router.post("/{authorization_id}/revoke", response_model=AuthorizationRead)
def revoke_authorization(
    authorization_id: uuid.UUID,
    payload: AuthorizationRevoke,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Revoke an authorization immediately."""
    return authorization_service.revoke_authorization(
        db,
        authorization_id=authorization_id,
        current_user=current_user,
        reason=payload.reason,
    )
