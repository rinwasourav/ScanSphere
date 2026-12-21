"""Aggregate router for /api/v1 endpoints."""

from __future__ import annotations

from fastapi import APIRouter

from . import auth, organizations, projects, targets

api_v1_router = APIRouter()
api_v1_router.include_router(auth.router)
api_v1_router.include_router(organizations.router)
api_v1_router.include_router(projects.router)
api_v1_router.include_router(targets.router)


@api_v1_router.get("/health", tags=["system"])
def v1_health() -> dict[str, str]:
    return {"status": "ok", "version": "v1"}
