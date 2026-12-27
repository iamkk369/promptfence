"""Health check API.

Reports backend liveness. This endpoint must not pretend that unimplemented
services or databases are connected.
"""

from fastapi import APIRouter

from app.config import settings

router = APIRouter(tags=["health"])


@router.get("/health")
def health():
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
    }