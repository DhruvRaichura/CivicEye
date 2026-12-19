from fastapi import APIRouter
from app.api.v1.endpoints import auth, authorizations, intelligence, scans, soc, targets

api_router = APIRouter()
api_router.include_router(auth.router, prefix="/auth", tags=["auth"])
api_router.include_router(targets.router, prefix="/targets", tags=["targets"])
api_router.include_router(
    authorizations.router, prefix="/authorizations", tags=["authorizations"]
)
api_router.include_router(scans.router, prefix="/scans", tags=["scans"])
api_router.include_router(
    intelligence.router, prefix="/intelligence", tags=["vulnerability-intelligence"]
)
api_router.include_router(soc.router, prefix="/soc", tags=["soc-monitoring"])
