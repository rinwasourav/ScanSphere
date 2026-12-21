"""Real PostgreSQL integration tests (Phase 1.2).

These tests execute against a live PostgreSQL database specified via
``SCANSPHERE_TEST_DATABASE_URL`` (for example, started with
``docker-compose.test.yml`` or the GitHub Actions PostgreSQL service).

When ``SCANSPHERE_REQUIRE_POSTGRES=1`` (CI mode), missing configuration or
connectivity fails loudly instead of skipping.
"""

from __future__ import annotations

import os
import sys
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import insert, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import Settings, get_settings
from app.core.rate_limit import SlidingWindowRateLimiter, get_rate_limiter
from app.core.security import hash_token
from app.database.session import create_db_engine, get_db
from app.main import create_app
from app.models.audit import AuditLog
from app.models.organization import Organization
from app.models.project import AuthorizationRecord, Project, Target
from app.models.user import EmailVerificationToken, RefreshSession, User
from app.services.email import InMemoryEmailSender, get_email_sender

PG_URL = os.environ.get("SCANSPHERE_TEST_DATABASE_URL", "")
REQUIRE_PG = os.environ.get("SCANSPHERE_REQUIRE_POSTGRES", "").lower() in ("1", "true", "yes")


def _alembic_config(db_url: str) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("prepend_sys_path", str(BACKEND_DIR))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def _reset_public_schema(db_url: str) -> None:
    engine = create_db_engine(db_url)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    engine.dispose()


def _sa_users_v1() -> sa.Table:
    meta = sa.MetaData()
    return sa.Table(
        "users",
        meta,
        sa.Column("id", sa.String(36)),
        sa.Column("email", sa.String(320)),
        sa.Column("full_name", sa.String(150)),
        sa.Column("password_hash", sa.String(512)),
        sa.Column("is_active", sa.Boolean()),
        sa.Column("is_super_admin", sa.Boolean()),
        sa.Column("email_verified", sa.Boolean()),
        sa.Column("failed_login_attempts", sa.Integer()),
        sa.Column("created_at", sa.DateTime(timezone=True)),
        sa.Column("updated_at", sa.DateTime(timezone=True)),
    )


@pytest.fixture
def pg_url() -> str:
    if not PG_URL:
        if REQUIRE_PG:
            pytest.fail("SCANSPHERE_TEST_DATABASE_URL must be set when SCANSPHERE_REQUIRE_POSTGRES=1.")
        pytest.skip("SCANSPHERE_TEST_DATABASE_URL not set; skipping live PostgreSQL test.")
    if not PG_URL.startswith("postgresql"):
        pytest.fail(f"SCANSPHERE_TEST_DATABASE_URL must be a PostgreSQL URL; got '{PG_URL}'.")
    _reset_public_schema(PG_URL)
    return PG_URL


@pytest.fixture
def pg_api(pg_url: str):
    """Freshly migrated PostgreSQL database + FastAPI TestClient with pooled sessions."""
    command.upgrade(_alembic_config(pg_url), "head")
    engine = create_db_engine(pg_url)
    session_factory = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    settings = Settings(
        environment="test",
        deployment_mode="cloud",
        allow_private_targets=False,
        database_url=pg_url,
        secret_key="pg-test-secret-key-that-is-well-over-32-chars-long!",
        max_failed_login_attempts=3,
        account_lockout_minutes=15,
        login_rate_limit_per_ip=200,
        login_rate_limit_per_email=100,
        verification_rate_limit_per_ip=200,
    )
    email_sender = InMemoryEmailSender()
    rate_limiter = SlidingWindowRateLimiter()
    app = create_app(settings)

    def _override_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_email_sender] = lambda: email_sender
    app.dependency_overrides[get_rate_limiter] = lambda: rate_limiter

    with TestClient(app) as client:
        yield client, session_factory, email_sender, engine

    engine.dispose()


def _register_verify_login(
    client: TestClient, email_sender: InMemoryEmailSender, email: str, org: str
) -> tuple[dict, str]:
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPostgresPassword123!",
            "full_name": "PG User",
            "organization_name": org,
        },
    )
    assert reg.status_code == 201, reg.text
    raw_token = email_sender.sent[-1].metadata["token"]
    ver = client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert ver.status_code == 200, ver.text
    tok = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongPostgresPassword123!"},
    )
    assert tok.status_code == 200, tok.text
    tokens = tok.json()
    me = client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )
    org_id = me.json()["memberships"][0]["organization_id"]
    return tokens, org_id


def test_postgres_alembic_upgrade_downgrade_and_data_preservation(pg_url: str):
    cfg = _alembic_config(pg_url)
    expected_tables = {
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
        "scans",
        "scan_jobs",
        "findings",
        "evidence",
    }

    # 1. Initial migration 0001 and seed existing rows.
    command.upgrade(cfg, "0001_initial_schema")
    engine = create_db_engine(pg_url)
    now = datetime.now(UTC)
    with engine.begin() as conn:
        conn.execute(
            insert(Organization.__table__).values(
                [
                    {
                        "id": "pg-org-a",
                        "name": "PG Org A",
                        "slug": "pg-org-a",
                        "subscription_plan": "free",
                        "created_at": now,
                        "updated_at": now,
                    },
                    {
                        "id": "pg-org-b",
                        "name": "PG Org B",
                        "slug": "pg-org-b",
                        "subscription_plan": "free",
                        "created_at": now,
                        "updated_at": now,
                    },
                ]
            )
        )
        conn.execute(
            insert(_sa_users_v1()).values(
                id="pg-user-1",
                email="pgkeep@example.com",
                full_name="Keep",
                password_hash="$argon2id$dummy",
                is_active=True,
                is_super_admin=False,
                email_verified=True,
                failed_login_attempts=0,
                created_at=now,
                updated_at=now,
            )
        )
        conn.execute(
            insert(Project.__table__).values(
                id="pg-proj-a",
                organization_id="pg-org-a",
                name="PG Project A",
                description="",
                created_at=now,
                updated_at=now,
            )
        )
        conn.execute(
            insert(Target.__table__).values(
                id="pg-targ-a",
                organization_id="pg-org-a",
                project_id="pg-proj-a",
                name="PG Target A",
                base_url="https://pg.example.com",
                hostname="pg.example.com",
                allow_subdomains=False,
                path_prefix="/",
                verification_method="dns_txt",
                verification_token="tok-pg",
                verification_status="pending",
                status="pending_verification",
                created_at=now,
                updated_at=now,
            )
        )
    engine.dispose()

    # 2. Upgrade to head (0002) and verify all rows preserved + composite FKs active.
    command.upgrade(cfg, "head")
    engine = create_db_engine(pg_url)
    tables = set(inspect(engine).get_table_names())
    assert expected_tables.issubset(tables)

    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as db:
        user = db.get(User, "pg-user-1")
        assert user is not None and user.email == "pgkeep@example.com"
        assert user.token_version == 0
        assert db.get(Target, "pg-targ-a") is not None

        # Cross-org Target FK mismatch must raise IntegrityError in PostgreSQL.
        db.add(
            Target(
                id=str(uuid.uuid4()),
                organization_id="pg-org-b",
                project_id="pg-proj-a",
                name="Cross-Org Target",
                base_url="https://cross.example.com",
                hostname="cross.example.com",
                verification_token="tok-cross",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        # Cross-org AuthorizationRecord FK mismatch must raise IntegrityError in PostgreSQL.
        db.add(
            AuthorizationRecord(
                id=str(uuid.uuid4()),
                organization_id="pg-org-b",
                target_id="pg-targ-a",
                approver_name="Attacker",
                attested_permission=True,
                expires_at=now + timedelta(days=7),
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        # Phase 2: cross-org Scan FK mismatch must raise IntegrityError in PostgreSQL.
        from app.models.scan import Evidence, Finding, Scan

        db.add(
            Scan(
                id=str(uuid.uuid4()),
                organization_id="pg-org-b",
                project_id="pg-proj-a",
                target_id="pg-targ-a",
                status="queued",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        # Phase 2: partial unique index allows at most one active scan per target.
        db.add(
            Scan(
                id="pg-scan-1",
                organization_id="pg-org-a",
                project_id="pg-proj-a",
                target_id="pg-targ-a",
                status="queued",
            )
        )
        db.commit()
        db.add(
            Scan(
                id="pg-scan-2",
                organization_id="pg-org-a",
                project_id="pg-proj-a",
                target_id="pg-targ-a",
                status="running",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        # Phase 2: cross-org Finding & Evidence FK mismatches must raise IntegrityError.
        db.add(
            Finding(
                id="pg-find-1",
                organization_id="pg-org-a",
                project_id="pg-proj-a",
                target_id="pg-targ-a",
                fingerprint="a" * 64,
                vulnerability_type="SQL Injection (SQLi)",
                title="SQL Injection (SQLi)",
                endpoint="https://pg.example.com/search",
                http_method="GET",
                parameter="q",
                severity="CRITICAL",
                confidence="high",
                verification_status="confirmed",
            )
        )
        db.commit()
        db.add(
            Evidence(
                id=str(uuid.uuid4()),
                organization_id="pg-org-b",
                finding_id="pg-find-1",
                indicator="cross-org",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
    engine.dispose()

    # 3. Downgrade to base and re-upgrade to head.
    command.downgrade(cfg, "base")
    engine = create_db_engine(pg_url)
    assert expected_tables.isdisjoint(set(inspect(engine).get_table_names()))
    engine.dispose()

    command.upgrade(cfg, "head")
    engine = create_db_engine(pg_url)
    assert expected_tables.issubset(set(inspect(engine).get_table_names()))
    engine.dispose()


def test_postgres_concurrent_refresh_single_winner_and_family_revocation(pg_api):
    client, session_factory, email_sender, _ = pg_api
    tokens, _ = _register_verify_login(client, email_sender, "race_pg@example.com", "Race PG")
    shared_refresh = tokens["refresh_token"]

    # Fire 6 concurrent refresh requests using independent SQLAlchemy sessions.
    worker_count = 6
    barrier = threading.Barrier(worker_count)
    statuses: list[int] = []
    issued_refresh: list[str] = []
    lock = threading.Lock()

    app = client.app

    def worker():
        with TestClient(app) as c:
            barrier.wait()
            resp = c.post("/api/v1/auth/refresh", json={"refresh_token": shared_refresh})
            with lock:
                statuses.append(resp.status_code)
                if resp.status_code == 200:
                    issued_refresh.append(resp.json()["refresh_token"])

    threads = [threading.Thread(target=worker) for _ in range(worker_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert statuses.count(200) == 1, f"Expected exactly 1 winner, got statuses={statuses}"
    assert statuses.count(401) == worker_count - 1
    assert len(issued_refresh) == 1

    # Replay detection from losing concurrent calls must revoke the entire token family,
    # invalidating even the winner's newly issued refresh token.
    followup = client.post("/api/v1/auth/refresh", json={"refresh_token": issued_refresh[0]})
    assert followup.status_code == 401

    with session_factory() as db:
        sessions = db.scalars(select(RefreshSession)).all()
        assert len(sessions) >= 2
        assert all(s.revoked_at is not None for s in sessions)
        reuse_logs = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.refresh_reuse_detected")
        ).all()
        assert len(reuse_logs) >= 1


def test_postgres_concurrent_email_verification_single_use(pg_api):
    client, session_factory, email_sender, _ = pg_api
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "ev_race@example.com",
            "password": "StrongPostgresPassword123!",
            "organization_name": "EV Race Org",
        },
    )
    assert reg.status_code == 201
    raw_token = email_sender.sent[-1].metadata["token"]

    with session_factory() as db:
        row = db.scalar(select(EmailVerificationToken))
        assert row is not None and row.token_hash == hash_token(raw_token)

    barrier = threading.Barrier(5)
    statuses: list[int] = []
    lock = threading.Lock()
    app = client.app

    def worker():
        with TestClient(app) as c:
            barrier.wait()
            resp = c.post("/api/v1/auth/verify-email", json={"token": raw_token})
            with lock:
                statuses.append(resp.status_code)

    threads = [threading.Thread(target=worker) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert statuses.count(200) == 1
    assert statuses.count(400) == 4


def test_postgres_cross_tenant_isolation_and_token_revocation(pg_api):
    client, _, email_sender, _ = pg_api
    tok_a, org_a = _register_verify_login(client, email_sender, "pga@example.com", "PG Tenant A")
    tok_b, _org_b = _register_verify_login(client, email_sender, "pgb@example.com", "PG Tenant B")

    headers_a = {"Authorization": f"Bearer {tok_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {tok_b['access_token']}"}

    proj = client.post(
        "/api/v1/projects",
        json={"organization_id": org_a, "name": "Tenant A App"},
        headers=headers_a,
    )
    assert proj.status_code == 201
    pid = proj.json()["id"]

    # Tenant B cannot read, modify, or delete Tenant A's project.
    assert client.get(f"/api/v1/projects/{pid}", headers=headers_b).status_code == 404
    assert (
        client.patch(f"/api/v1/projects/{pid}", json={"name": "Pwned"}, headers=headers_b).status_code
        == 404
    )
    assert client.delete(f"/api/v1/projects/{pid}", headers=headers_b).status_code == 404

    # Immediate access-token revocation on logout in PostgreSQL.
    assert (
        client.post(
            "/api/v1/auth/logout",
            json={"refresh_token": tok_a["refresh_token"]},
            headers=headers_a,
        ).status_code
        == 204
    )
    assert client.get("/api/v1/auth/me", headers=headers_a).status_code == 401
