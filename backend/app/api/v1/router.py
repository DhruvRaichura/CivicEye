from fastapi import APIRouter
from app.api.v1.endpoints import auth, authorizations, targets

api_router = APIRouter()
api_router.include_router(auth.router, prefix="/auth", tags=["auth"])
api_router.include_router(targets.router, prefix="/targets", tags=["targets"])
api_router.include_router(
    authorizations.router, prefix="/authorizations", tags=["authorizations"]
)
