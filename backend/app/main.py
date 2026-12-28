"""PromptFence backend application factory.

M1 foundation: minimal FastAPI application with a health endpoint and CORS
restricted to the local frontend development origin.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.audit import router as audit_router
from app.api.gateway import router as gateway_router
from app.api.security_lab import router as security_lab_router
from app.api.health import router as health_router
from app.config import settings

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Runtime security gateway for tool-using AI agents",
)

# CORS is restricted to the local frontend development origin only.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_origin],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

app.include_router(health_router, prefix=settings.api_prefix)
app.include_router(gateway_router, prefix=settings.api_prefix)
app.include_router(audit_router, prefix=settings.api_prefix)
app.include_router(security_lab_router, prefix=settings.api_prefix)


@app.get("/", tags=["root"])
def read_root():
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "status": "running",
    }