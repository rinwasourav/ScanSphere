"""Phase 1 tests: FastAPI control plane, auth, RBAC, tenant isolation, and Alembic."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import Settings, get_settings
from app.core.rate_limit import SlidingWindowRateLimiter, get_rate_limiter
from app.core.security import verify_password
from app.database.base import Base
from app.database.session import create_db_engine, get_db
from app.main import create_app
from app.models.user import User
from app.services.email import InMemoryEmailSender, get_email_sender


@pytest.fixture
def api_env(tmp_path):
    """Isolated FastAPI TestClient backed by a fresh temp SQLite database."""
    db_path = tmp_path / "test_scansphere.db"
    db_url = f"sqlite:///{db_path}"
    test_settings = Settings(
        environment="test",
        deployment_mode="cloud",
        allow_private_targets=False,
        database_url=db_url,
        secret_key="test-secret-key-that-is-well-over-32-chars-long!",
        max_failed_login_attempts=3,
        account_lockout_minutes=15,
        login_rate_limit_per_ip=100,
        login_rate_limit_per_email=50,
    )
    engine = create_db_engine(db_url)
    Base.metadata.create_all(bind=engine)
    session_local = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    email_sender = InMemoryEmailSender()
    rate_limiter = SlidingWindowRateLimiter()

    app = create_app(test_settings)

    def _override_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_email_sender] = lambda: email_sender
    app.dependency_overrides[get_rate_limiter] = lambda: rate_limiter

    with TestClient(app) as client:
        yield client, session_local, email_sender

    engine.dispose()


def _register(
    client: TestClient,
    email: str,
    password: str,
    org_name: str,
    full_name: str = "User",
    *,
    email_sender: InMemoryEmailSender | None = None,
    verify: bool = True,
):
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": full_name,
            "organization_name": org_name,
        },
    )
    assert resp.status_code == 201, resp.text
    if verify and email_sender is not None:
        token = email_sender.sent[-1].metadata["token"]
        verify_resp = client.post("/api/v1/auth/verify-email", json={"token": token})
        assert verify_resp.status_code == 200, verify_resp.text
    return resp.json()


def _login(client: TestClient, email: str, password: str) -> dict:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _auth_headers(tokens: dict) -> dict[str, str]:
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def test_health_and_security_headers(api_env):
    client, _, _ = api_env
    root_health = client.get("/health")
    assert root_health.status_code == 200
    assert root_health.json()["status"] == "ok"
    assert root_health.headers["x-content-type-options"] == "nosniff"
    assert root_health.headers["x-frame-options"] == "DENY"

    v1_health = client.get("/api/v1/health")
    assert v1_health.status_code == 200
    assert v1_health.headers["cache-control"] == "no-store"


def test_register_hashes_password_with_argon2id_and_creates_org(api_env):
    client, session_local, email_sender = api_env
    user_data = _register(
        client,
        "alice@example.com",
        "StrongPassword123!",
        "Acme Security",
        "Alice",
        email_sender=email_sender,
    )
    assert user_data["email"] == "alice@example.com"
    assert user_data["email_verified"] is False

    # Duplicate registration rejected
    dup = client.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "password": "StrongPassword123!"},
    )
    assert dup.status_code == 409

    with session_local() as db:
        user = db.scalar(select(User).where(User.email == "alice@example.com"))
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert user.email_verified is True
        assert verify_password("StrongPassword123!", user.password_hash)

    tokens = _login(client, "alice@example.com", "StrongPassword123!")
    me = client.get("/api/v1/auth/me", headers=_auth_headers(tokens))
    assert me.status_code == 200
    body = me.json()
    assert len(body["memberships"]) == 1
    assert body["memberships"][0]["organization_name"] == "Acme Security"
    assert body["memberships"][0]["role"] == "org_admin"


def test_login_lockout_after_repeated_failures_returns_generic_401(api_env):
    client, session_local, email_sender = api_env
    _register(client, "bob@example.com", "StrongPassword123!", "Bob Org", email_sender=email_sender)

    for _ in range(3):
        bad = client.post(
            "/api/v1/auth/login",
            json={"email": "bob@example.com", "password": "wrong-password"},
        )
        assert bad.status_code == 401
        assert bad.json()["error"]["message"] == "Invalid email or password."

    # Account is locked: even correct password returns identical 401 (no enumeration).
    locked = client.post(
        "/api/v1/auth/login",
        json={"email": "bob@example.com", "password": "StrongPassword123!"},
    )
    assert locked.status_code == 401
    assert locked.json()["error"]["message"] == "Invalid email or password."

    with session_local() as db:
        bob = db.scalar(select(User).where(User.email == "bob@example.com"))
        assert bob is not None and bob.locked_until is not None


def test_refresh_rotation_reuse_detection_and_logout(api_env):
    client, _, email_sender = api_env
    _register(
        client, "carol@example.com", "StrongPassword123!", "Carol Org", email_sender=email_sender
    )
    tokens_1 = _login(client, "carol@example.com", "StrongPassword123!")

    # Rotate refresh token once
    r1 = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens_1["refresh_token"]})
    assert r1.status_code == 200
    tokens_2 = r1.json()
    assert tokens_2["refresh_token"] != tokens_1["refresh_token"]

    # Replaying the already-rotated token must fail AND revoke the family (tokens_2).
    replay = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens_1["refresh_token"]})
    assert replay.status_code == 401

    after_replay = client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens_2["refresh_token"]}
    )
    assert after_replay.status_code == 401

    # Fresh login + logout invalidates both the refresh token AND access token.
    tokens_3 = _login(client, "carol@example.com", "StrongPassword123!")
    out = client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": tokens_3["refresh_token"]},
        headers=_auth_headers(tokens_3),
    )
    assert out.status_code == 204
    assert (
        client.post(
            "/api/v1/auth/refresh", json={"refresh_token": tokens_3["refresh_token"]}
        ).status_code
        == 401
    )
    assert client.get("/api/v1/auth/me", headers=_auth_headers(tokens_3)).status_code == 401


def test_cross_tenant_isolation_and_rbac(api_env):
    client, _, email_sender = api_env
    _register(
        client, "admin_a@example.com", "StrongPassword123!", "Org A", email_sender=email_sender
    )
    _register(
        client, "admin_b@example.com", "StrongPassword123!", "Org B", email_sender=email_sender
    )
    _register(
        client,
        "analyst@example.com",
        "StrongPassword123!",
        "Analyst Personal",
        email_sender=email_sender,
    )
    _register(
        client,
        "viewer@example.com",
        "StrongPassword123!",
        "Viewer Personal",
        email_sender=email_sender,
    )

    tok_a = _login(client, "admin_a@example.com", "StrongPassword123!")
    tok_b = _login(client, "admin_b@example.com", "StrongPassword123!")
    tok_analyst = _login(client, "analyst@example.com", "StrongPassword123!")
    tok_viewer = _login(client, "viewer@example.com", "StrongPassword123!")

    org_a_id = client.get("/api/v1/auth/me", headers=_auth_headers(tok_a)).json()["memberships"][0][
        "organization_id"
    ]

    # Org Admin A cannot grant super_admin.
    esc = client.post(
        f"/api/v1/organizations/{org_a_id}/members",
        json={"email": "analyst@example.com", "role": "super_admin"},
        headers=_auth_headers(tok_a),
    )
    assert esc.status_code == 403

    # Add analyst and viewer to Org A.
    assert (
        client.post(
            f"/api/v1/organizations/{org_a_id}/members",
            json={"email": "analyst@example.com", "role": "security_analyst"},
            headers=_auth_headers(tok_a),
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/organizations/{org_a_id}/members",
            json={"email": "viewer@example.com", "role": "viewer"},
            headers=_auth_headers(tok_a),
        ).status_code
        == 201
    )

    # Analyst creates a project in Org A; Viewer cannot create projects.
    proj_resp = client.post(
        "/api/v1/projects",
        json={"organization_id": org_a_id, "name": "Customer Portal", "description": "Primary app"},
        headers=_auth_headers(tok_analyst),
    )
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]

    assert (
        client.post(
            "/api/v1/projects",
            json={"organization_id": org_a_id, "name": "Blocked"},
            headers=_auth_headers(tok_viewer),
        ).status_code
        == 403
    )

    # Viewer can read the project, cannot delete it, cannot view audit logs.
    assert (
        client.get(f"/api/v1/projects/{project_id}", headers=_auth_headers(tok_viewer)).status_code
        == 200
    )
    assert (
        client.delete(
            f"/api/v1/projects/{project_id}", headers=_auth_headers(tok_viewer)
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/projects/{project_id}", headers=_auth_headers(tok_analyst)
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/organizations/{org_a_id}/audit-logs", headers=_auth_headers(tok_viewer)
        ).status_code
        == 403
    )

    # Cross-tenant isolation: Admin B must NOT see or mutate Org A's resources.
    assert (
        client.get(f"/api/v1/projects/{project_id}", headers=_auth_headers(tok_b)).status_code
        == 404
    )
    assert (
        client.patch(
            f"/api/v1/projects/{project_id}",
            json={"name": "Hijacked"},
            headers=_auth_headers(tok_b),
        ).status_code
        == 404
    )
    assert (
        client.delete(f"/api/v1/projects/{project_id}", headers=_auth_headers(tok_b)).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/organizations/{org_a_id}/audit-logs", headers=_auth_headers(tok_b)
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/organizations/{org_a_id}/members", headers=_auth_headers(tok_b)
        ).status_code
        == 404
    )

    logs_resp = client.get(
        f"/api/v1/organizations/{org_a_id}/audit-logs", headers=_auth_headers(tok_a)
    )
    assert logs_resp.status_code == 200
    actions = {item["action"] for item in logs_resp.json()}
    assert "project.created" in actions
    assert "org.member_added" in actions


def test_target_ssrf_validation_and_separate_authorization_record(api_env):
    client, _, email_sender = api_env
    _register(
        client, "owner@example.com", "StrongPassword123!", "Target Org", email_sender=email_sender
    )
    tok = _login(client, "owner@example.com", "StrongPassword123!")
    org_id = client.get("/api/v1/auth/me", headers=_auth_headers(tok)).json()["memberships"][0][
        "organization_id"
    ]
    project_id = client.post(
        "/api/v1/projects",
        json={"organization_id": org_id, "name": "Prod Web"},
        headers=_auth_headers(tok),
    ).json()["id"]

    for bad_url in [
        "http://127.0.0.1:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "https://admin:secret@example.com/",
    ]:
        r = client.post(
            "/api/v1/targets",
            json={"project_id": project_id, "name": "Bad", "base_url": bad_url},
            headers=_auth_headers(tok),
        )
        assert r.status_code == 400, f"{bad_url} should be rejected, got {r.status_code}"

    created = client.post(
        "/api/v1/targets",
        json={
            "project_id": project_id,
            "name": "Example App",
            "base_url": "https://app.example.com",
            "verification_method": "dns_txt",
        },
        headers=_auth_headers(tok),
    )
    assert created.status_code == 201
    target = created.json()
    assert target["verification_status"] == "pending"
    assert target["challenge"]["dns_record_name"] == "_scansphere-verify.app.example.com"
    assert target["challenge"]["token"].startswith("scansphere-verify-")

    future = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    assert (
        client.post(
            f"/api/v1/targets/{target['id']}/authorizations",
            json={"approver_name": "CISO", "attested_permission": False, "expires_at": future},
            headers=_auth_headers(tok),
        ).status_code
        == 400
    )
    assert (
        client.post(
            f"/api/v1/targets/{target['id']}/authorizations",
            json={"approver_name": "CISO", "attested_permission": True, "expires_at": past},
            headers=_auth_headers(tok),
        ).status_code
        == 400
    )

    auth_resp = client.post(
        f"/api/v1/targets/{target['id']}/authorizations",
        json={
            "approver_name": "Jane Doe (CISO)",
            "scope_notes": "Only /api and web app, no DoS.",
            "rules_of_engagement": "Low-impact profile during business hours.",
            "reference_document": "SOW-2026-042",
            "attested_permission": True,
            "expires_at": future,
        },
        headers=_auth_headers(tok),
    )
    assert auth_resp.status_code == 201
    assert auth_resp.json()["reference_document"] == "SOW-2026-042"

    assert client.get("/api/v1/projects").status_code == 401
    assert client.get("/api/v1/targets").status_code == 401


def test_alembic_upgrade_and_downgrade_round_trip(tmp_path):
    db_path = tmp_path / "alembic_check.db"
    db_url = f"sqlite:///{db_path}"
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("prepend_sys_path", str(BACKEND_DIR))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    tables = set(inspect(engine).get_table_names())
    expected = {
        "users",
        "refresh_sessions",
        "email_verification_tokens",
        "revoked_access_tokens",
        "organizations",
        "memberships",
        "projects",
        "targets",
        "authorizations",
        "audit_logs",
    }
    assert expected.issubset(tables)
    engine.dispose()

    command.downgrade(cfg, "base")
    engine = create_db_engine(db_url)
    remaining = set(inspect(engine).get_table_names())
    assert expected.isdisjoint(remaining)
    engine.dispose()


def test_production_settings_guards():
    # Missing explicit secret_key in production must fail.
    with pytest.raises(ValueError):
        Settings(
            environment="production",
            debug=False,
            database_url="postgresql+psycopg://u:p@db/scansphere",
        )
    # Placeholder secret_key must fail.
    with pytest.raises(ValueError):
        Settings(
            environment="production",
            debug=False,
            secret_key="change_me_" + "a" * 40,
            database_url="postgresql+psycopg://u:p@db/scansphere",
        )
    # Short secret_key must fail.
    with pytest.raises(ValueError):
        Settings(
            environment="production",
            debug=False,
            secret_key="short",
            database_url="postgresql+psycopg://u:p@db/scansphere",
        )
    # SQLite in production must fail.
    with pytest.raises(ValueError):
        Settings(
            environment="production",
            debug=False,
            secret_key="x" * 48,
            database_url="sqlite:///./prod.db",
        )
    # Private targets in cloud mode must fail.
    with pytest.raises(ValueError):
        Settings(
            deployment_mode="cloud",
            allow_private_targets=True,
        )
