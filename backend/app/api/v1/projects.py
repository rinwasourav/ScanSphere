"""Tenant-isolated project CRUD endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core.permissions import (
    ADMIN_ROLES,
    READ_ROLES,
    WRITE_ROLES,
    get_org_membership,
    require_verified_user,
    user_org_ids,
)
from ...database.session import get_db
from ...models.project import Project
from ...models.user import User
from ...schemas.project import ProjectCreate, ProjectOut, ProjectUpdate
from ...services.audit import record_audit_event

router = APIRouter(prefix="/projects", tags=["projects"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> ProjectOut:
    get_org_membership(db, current_user, payload.organization_id, allowed_roles=WRITE_ROLES)
    project = Project(
        organization_id=payload.organization_id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        created_by_id=current_user.id,
    )
    db.add(project)
    db.flush()
    record_audit_event(
        db,
        action="project.created",
        organization_id=project.organization_id,
        actor_id=current_user.id,
        resource_type="project",
        resource_id=project.id,
        ip_address=_client_ip(request),
        details={"name": project.name},
    )
    db.commit()
    db.refresh(project)
    return ProjectOut.model_validate(project)


@router.get("", response_model=list[ProjectOut])
def list_projects(
    organization_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> list[ProjectOut]:
    if organization_id is not None:
        get_org_membership(db, current_user, organization_id, allowed_roles=READ_ROLES)
        stmt = select(Project).where(Project.organization_id == organization_id)
    elif current_user.is_super_admin:
        stmt = select(Project)
    else:
        org_ids = user_org_ids(db, current_user)
        if not org_ids:
            return []
        stmt = select(Project).where(Project.organization_id.in_(org_ids))

    rows = db.scalars(
        stmt.order_by(Project.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return [ProjectOut.model_validate(p) for p in rows]


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(
    project_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> ProjectOut:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    get_org_membership(db, current_user, project.organization_id, allowed_roles=READ_ROLES)
    return ProjectOut.model_validate(project)


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: str,
    payload: ProjectUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> ProjectOut:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    get_org_membership(db, current_user, project.organization_id, allowed_roles=WRITE_ROLES)

    if payload.name is not None:
        project.name = payload.name.strip()
    if payload.description is not None:
        project.description = payload.description.strip()

    record_audit_event(
        db,
        action="project.updated",
        organization_id=project.organization_id,
        actor_id=current_user.id,
        resource_type="project",
        resource_id=project.id,
        ip_address=_client_ip(request),
        details={"name": project.name},
    )
    db.commit()
    db.refresh(project)
    return ProjectOut.model_validate(project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def delete_project(
    project_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> Response:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    get_org_membership(db, current_user, project.organization_id, allowed_roles=ADMIN_ROLES)

    org_id = project.organization_id
    db.delete(project)
    record_audit_event(
        db,
        action="project.deleted",
        organization_id=org_id,
        actor_id=current_user.id,
        resource_type="project",
        resource_id=project_id,
        ip_address=_client_ip(request),
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
