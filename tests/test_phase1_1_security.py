"""Phase 1.1 security regression tests."""

from __future__ import annotations

import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import requests
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from webscanner.scope import ScopePolicy

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import Settings, get_settings
from app.core.rate_limit import SlidingWindowRateLimiter, get_rate_limiter
from app.core.security import hash_token
from app.database.base import Base
from app.database.session import create_db_engine, get_db
from app.main import create_app
from app.models.audit import AuditLog
from app.models.organization import Organization
from app.models.project import AuthorizationRecord, Project, Target
from app.models.user import EmailVerificationToken, User
from app.services.audit import REDACTED, _sanitize_details
from app.services.email import InMemoryEmailSender, get_email_sender
from app.services.target_verification import (
    VerificationResult,
    get_target_verifier,
    verify_dns_txt,
    verify_http_file,
)


def _make_env(tmp_path, **setting_overrides):
    db_path = tmp_path / "phase1_1.db"
    db_url = f"sqlite:///{db_path}"
    defaults = {
        "environment": "test",
        "deployment_mode": "cloud",
        "allow_private_targets": False,
        "database_url": db_url,
        "secret_key": "test-secret-key-that-is-well-over-32-chars-long!",
        "max_failed_login_attempts": 3,
        "account_lockout_minutes": 15,
        "login_rate_limit_per_ip": 50,
        "login_rate_limit_per_email": 50,
        "verification_rate_limit_per_ip": 50,
    }
    defaults.update(setting_overrides)
    settings = Settings(**defaults)
    engine = create_db_engine(db_url)
    Base.metadata.create_all(bind=engine)
    session_local = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    email_sender = InMemoryEmailSender()
    rate_limiter = SlidingWindowRateLimiter()
    verifier_state = {"dns_verified": False, "http_verified": False}

    def _dns_stub(hostname: str, expected_token: str) -> VerificationResult:
        if verifier_state["dns_verified"]:
            return VerificationResult(True, "dns_txt", f"Verified TXT for {hostname}.")
        return VerificationResult(False, "dns_txt", f"TXT record missing for {hostname}.")

    def _http_stub(base_url: str, expected_token: str, *, scope_policy) -> VerificationResult:
        if verifier_state["http_verified"]:
            return VerificationResult(True, "http_file", "Verified HTTP file.")
        return VerificationResult(False, "http_file", "HTTP challenge file mismatch.")

    app = create_app(settings)

    def _override_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_email_sender] = lambda: email_sender
    app.dependency_overrides[get_rate_limiter] = lambda: rate_limiter
    app.dependency_overrides[get_target_verifier] = lambda: {
        "dns_txt": _dns_stub,
        "http_file": _http_stub,
    }
    return app, engine, session_local, email_sender, rate_limiter, verifier_state


def _auth(tokens: dict) -> dict[str, str]:
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _register_and_verify(client: TestClient, email_sender: InMemoryEmailSender, email: str, org: str):
    r = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "VeryStrongPassword123!",
            "full_name": "Tester",
            "organization_name": org,
        },
    )
    assert r.status_code == 201
    raw_token = email_sender.sent[-1].metadata["token"]
    v = client.post("/api/v1/auth/verify-email", json={"token": raw_token})
    assert v.status_code == 200
    tok = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "VeryStrongPassword123!"},
    ).json()
    org_id = client.get("/api/v1/auth/me", headers=_auth(tok)).json()["memberships"][0][
        "organization_id"
    ]
    return tok, org_id


# ---------------------------------------------------------------------------
# 1. Email verification
# ---------------------------------------------------------------------------


def test_email_verification_hashed_single_use_and_protects_routes(tmp_path):
    app, engine, session_local, email_sender, _, _ = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "email": "unverified@example.com",
                    "password": "VeryStrongPassword123!",
                    "full_name": "Unverified",
                    "organization_name": "Pending Org",
                },
            )
            assert reg.status_code == 201
            raw_token = email_sender.sent[-1].metadata["token"]

            # Raw token MUST NOT be stored in DB — only SHA-256 hash.
            with session_local() as db:
                row = db.scalar(select(EmailVerificationToken))
                assert row is not None
                assert row.token_hash != raw_token
                assert row.token_hash == hash_token(raw_token)

            # Unverified user may login and call /me, but is BLOCKED from protected routes.
            tokens = client.post(
                "/api/v1/auth/login",
                json={"email": "unverified@example.com", "password": "VeryStrongPassword123!"},
            ).json()
            assert client.get("/api/v1/auth/me", headers=_auth(tokens)).status_code == 200
            assert client.get("/api/v1/organizations", headers=_auth(tokens)).status_code == 403
            assert client.get("/api/v1/projects", headers=_auth(tokens)).status_code == 403
            assert client.get("/api/v1/targets", headers=_auth(tokens)).status_code == 403

            # Verify once succeeds; second use (replay) fails.
            assert (
                client.post("/api/v1/auth/verify-email", json={"token": raw_token}).status_code
                == 200
            )
            assert (
                client.post("/api/v1/auth/verify-email", json={"token": raw_token}).status_code
                == 400
            )
            assert client.get("/api/v1/organizations", headers=_auth(tokens)).status_code == 200

            # Resend returns identical generic 202 for existing & nonexistent emails.
            r_existing = client.post(
                "/api/v1/auth/resend-verification", json={"email": "unverified@example.com"}
            )
            r_unknown = client.post(
                "/api/v1/auth/resend-verification", json={"email": "nobody@example.com"}
            )
            assert r_existing.status_code == r_unknown.status_code == 202
            assert r_existing.json() == r_unknown.json()
    finally:
        engine.dispose()


def test_expired_email_verification_token_is_rejected(tmp_path):
    app, engine, session_local, email_sender, _, _ = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            client.post(
                "/api/v1/auth/register",
                json={
                    "email": "exp@example.com",
                    "password": "VeryStrongPassword123!",
                    "organization_name": "Exp Org",
                },
            )
            raw_token = email_sender.sent[-1].metadata["token"]
            with session_local() as db:
                row = db.scalar(select(EmailVerificationToken))
                assert row is not None
                row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
                db.commit()

            resp = client.post("/api/v1/auth/verify-email", json={"token": raw_token})
            assert resp.status_code == 400
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 2. Refresh-token concurrency & access-token revocation
# ---------------------------------------------------------------------------


def test_concurrent_refresh_requests_allow_only_single_winner(tmp_path):
    app, engine, _, email_sender, _, _ = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            tokens, _ = _register_and_verify(client, email_sender, "race@example.com", "Race Org")
            shared_refresh = tokens["refresh_token"]

        barrier = threading.Barrier(5)
        statuses: list[int] = []
        new_tokens: list[str] = []
        lock = threading.Lock()

        def worker():
            with TestClient(app) as c:
                barrier.wait()
                resp = c.post("/api/v1/auth/refresh", json={"refresh_token": shared_refresh})
                with lock:
                    statuses.append(resp.status_code)
                    if resp.status_code == 200:
                        new_tokens.append(resp.json()["refresh_token"])

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Strictly AT MOST one winner (never multiple valid rotated sessions!).
        assert statuses.count(200) <= 1
        assert statuses.count(401) >= 4
        assert len(new_tokens) <= 1
    finally:
        engine.dispose()


def test_logout_and_logout_all_revoke_access_tokens_immediately(tmp_path):
    app, engine, _, email_sender, _, _ = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            tok1, _ = _register_and_verify(client, email_sender, "sess@example.com", "Sess Org")
            tok2 = client.post(
                "/api/v1/auth/login",
                json={"email": "sess@example.com", "password": "VeryStrongPassword123!"},
            ).json()

            # Single logout revokes tok1 immediately while tok2 remains valid.
            assert (
                client.post(
                    "/api/v1/auth/logout",
                    json={"refresh_token": tok1["refresh_token"]},
                    headers=_auth(tok1),
                ).status_code
                == 204
            )
            assert client.get("/api/v1/auth/me", headers=_auth(tok1)).status_code == 401
            assert client.get("/api/v1/auth/me", headers=_auth(tok2)).status_code == 200

            # logout with all_sessions=True bumps token_version and kills tok2 + tok3.
            tok3 = client.post(
                "/api/v1/auth/login",
                json={"email": "sess@example.com", "password": "VeryStrongPassword123!"},
            ).json()
            assert (
                client.post(
                    "/api/v1/auth/logout",
                    json={"all_sessions": True},
                    headers=_auth(tok2),
                ).status_code
                == 204
            )
            assert client.get("/api/v1/auth/me", headers=_auth(tok2)).status_code == 401
            assert client.get("/api/v1/auth/me", headers=_auth(tok3)).status_code == 401
            assert (
                client.post(
                    "/api/v1/auth/refresh", json={"refresh_token": tok3["refresh_token"]}
                ).status_code
                == 401
            )
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 3. Login rate limiting & anti-enumeration
# ---------------------------------------------------------------------------


def test_login_rate_limiting_returns_429_with_retry_after(tmp_path):
    app, engine, _, _, _, _ = _make_env(
        tmp_path,
        login_rate_limit_per_ip=3,
        login_rate_limit_per_email=10,
    )
    try:
        with TestClient(app) as client:
            for _ in range(3):
                r = client.post(
                    "/api/v1/auth/login",
                    json={"email": "missing@example.com", "password": "wrong-password"},
                )
                assert r.status_code == 401
            blocked = client.post(
                "/api/v1/auth/login",
                json={"email": "missing@example.com", "password": "wrong-password"},
            )
            assert blocked.status_code == 429
            assert int(blocked.headers["retry-after"]) >= 1
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 4. Target ownership verification & scan eligibility gate
# ---------------------------------------------------------------------------


def test_verify_dns_txt_and_http_file_unit():
    ok = verify_dns_txt(
        "app.example.com",
        "scansphere-verify-abc",
        txt_resolver=lambda name: ["scansphere-verify-abc"],
    )
    assert ok.verified is True

    bad = verify_dns_txt(
        "app.example.com",
        "scansphere-verify-abc",
        txt_resolver=lambda name: ["wrong-token"],
    )
    assert bad.verified is False

    policy = ScopePolicy.from_target(
        "https://app.example.com", resolver=lambda h, p: ["93.184.216.34"]
    )
    fake_client = MagicMock()
    resp = requests.Response()
    resp.status_code = 200
    resp._content = b"scansphere-verify-http123\n"
    fake_client.get.return_value = resp
    http_ok = verify_http_file(
        "https://app.example.com",
        "scansphere-verify-http123",
        scope_policy=policy,
        http_client=fake_client,
    )
    assert http_ok.verified is True

    # Oversized body rejected
    huge = requests.Response()
    huge.status_code = 200
    huge._content = b"A" * 5000
    fake_client.get.return_value = huge
    http_huge = verify_http_file(
        "https://app.example.com",
        "A" * 5000,
        scope_policy=policy,
        http_client=fake_client,
    )
    assert http_huge.verified is False


def test_target_verify_and_scan_readiness_gate(tmp_path):
    app, engine, _, email_sender, _, verifier_state = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            tok, org_id = _register_and_verify(client, email_sender, "sec@example.com", "Sec Org")
            proj_id = client.post(
                "/api/v1/projects",
                json={"organization_id": org_id, "name": "Portal"},
                headers=_auth(tok),
            ).json()["id"]
            target = client.post(
                "/api/v1/targets",
                json={
                    "project_id": proj_id,
                    "name": "Web App",
                    "base_url": "https://app.example.com",
                    "verification_method": "dns_txt",
                },
                headers=_auth(tok),
            ).json()
            tid = target["id"]

            # Failed proof leaves target pending and ineligible.
            fail_v = client.post(f"/api/v1/targets/{tid}/verify", headers=_auth(tok))
            assert fail_v.status_code == 400
            readiness = client.get(
                f"/api/v1/targets/{tid}/scan-readiness", headers=_auth(tok)
            ).json()
            assert readiness["eligible"] is False
            assert readiness["ownership_verified"] is False
            assert readiness["has_active_authorization"] is False

            # Ownership verified alone is NOT enough without written authorization.
            verifier_state["dns_verified"] = True
            ok_v = client.post(f"/api/v1/targets/{tid}/verify", headers=_auth(tok))
            assert ok_v.status_code == 200
            assert ok_v.json()["verification_status"] == "verified"

            readiness_2 = client.get(
                f"/api/v1/targets/{tid}/scan-readiness", headers=_auth(tok)
            ).json()
            assert readiness_2["eligible"] is False
            assert readiness_2["ownership_verified"] is True
            assert readiness_2["has_active_authorization"] is False

            # Adding active written authorization unlocks scan eligibility.
            future = (datetime.now(timezone.utc) + timedelta(days=14)).isoformat()
            auth_resp = client.post(
                f"/api/v1/targets/{tid}/authorizations",
                json={
                    "approver_name": "CISO",
                    "attested_permission": True,
                    "expires_at": future,
                },
                headers=_auth(tok),
            )
            assert auth_resp.status_code == 201
            readiness_3 = client.get(
                f"/api/v1/targets/{tid}/scan-readiness", headers=_auth(tok)
            ).json()
            assert readiness_3["eligible"] is True
            assert readiness_3["reasons"] == []
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 5. DB consistency constraints & data-preserving migration 0001 -> 0002
# ---------------------------------------------------------------------------


def test_alembic_0002_preserves_data_and_enforces_org_consistency(tmp_path):
    db_path = tmp_path / "migration_test.db"
    db_url = f"sqlite:///{db_path}"
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("prepend_sys_path", str(BACKEND_DIR))
    cfg.set_main_option("sqlalchemy.url", db_url)

    # Start at 0001 and insert real rows.
    command.upgrade(cfg, "0001_initial_schema")
    engine = create_db_engine(db_url)
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        conn.execute(
            insert(Organization.__table__).values(
                [
                    {"id": "org-a", "name": "Org A", "slug": "org-a", "subscription_plan": "free", "created_at": now, "updated_at": now},
                    {"id": "org-b", "name": "Org B", "slug": "org-b", "subscription_plan": "free", "created_at": now, "updated_at": now},
                ]
            )
        )
        conn.execute(
            insert(sa_users_v1()).values(
                id="user-1",
                email="keep@example.com",
                full_name="Keep Me",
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
                id="proj-a",
                organization_id="org-a",
                name="Project A",
                description="",
                created_at=now,
                updated_at=now,
            )
        )
        conn.execute(
            insert(Target.__table__).values(
                id="targ-a",
                organization_id="org-a",
                project_id="proj-a",
                name="Target A",
                base_url="https://a.example.com",
                hostname="a.example.com",
                allow_subdomains=False,
                path_prefix="/",
                verification_method="dns_txt",
                verification_token="tok",
                verification_status="pending",
                status="pending_verification",
                created_at=now,
                updated_at=now,
            )
        )
    engine.dispose()

    # Upgrade to head (0002) and verify rows preserved + token_version defaulted to 0.
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as db:
        u = db.get(User, "user-1")
        assert u is not None and u.email == "keep@example.com" and u.token_version == 0
        assert db.get(Target, "targ-a") is not None

        # Cross-org target pointing to Org A's project under Org B MUST fail FK check!
        db.add(
            Target(
                id="bad-targ",
                organization_id="org-b",
                project_id="proj-a",
                name="Mismatch",
                base_url="https://bad.example.com",
                hostname="bad.example.com",
                verification_token="tok2",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        # Cross-org authorization pointing to Org A's target under Org B MUST fail FK check!
        db.add(
            AuthorizationRecord(
                id="bad-auth",
                organization_id="org-b",
                target_id="targ-a",
                approver_name="Attacker",
                attested_permission=True,
                expires_at=now + timedelta(days=5),
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
    engine.dispose()

    # Verify clean downgrade back to 0001.
    command.downgrade(cfg, "0001_initial_schema")


def sa_users_v1():
    import sqlalchemy as sa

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


# ---------------------------------------------------------------------------
# 6. API security: error sanitization, audit redaction, whitespace validation
# ---------------------------------------------------------------------------


def test_validation_errors_sanitize_raw_input_and_reject_whitespace(tmp_path):
    app, engine, _, email_sender, _, _ = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            bad = client.post(
                "/api/v1/auth/register",
                json={
                    "email": "valid@example.com",
                    "password": "   ",
                    "organization_name": "   ",
                },
            )
            assert bad.status_code == 422
            raw_text = bad.text
            assert '"input"' not in raw_text

            # Control character in organization name rejected
            bad2 = client.post(
                "/api/v1/auth/register",
                json={
                    "email": "ok@example.com",
                    "password": "VeryStrongPassword123!",
                    "organization_name": "Bad\r\nOrg",
                },
            )
            assert bad2.status_code == 422

            # Sensitive password string in failing short-password request must NOT be echoed.
            leak_check = client.post(
                "/api/v1/auth/register",
                json={"email": "short@example.com", "password": "MyTinyPassword"},
            )
            assert leak_check.status_code == 201  # >= 10 chars is valid

            too_short = client.post(
                "/api/v1/auth/register",
                json={"email": "short2@example.com", "password": "Tiny1"},
            )
            assert too_short.status_code == 422
            assert "Tiny1" not in too_short.text

            # Verified user still cannot create whitespace-only project name.
            tok, org_id = _register_and_verify(client, email_sender, "ws@example.com", "WS Org")
            ws_proj = client.post(
                "/api/v1/projects",
                json={"organization_id": org_id, "name": "    "},
                headers=_auth(tok),
            )
            assert ws_proj.status_code == 422
    finally:
        engine.dispose()


def test_audit_log_redaction_recursive_and_value_patterns():
    cleaned = _sanitize_details(
        {
            "nested": {
                "api_key": "sk-live-secret",
                "totp_secret": "JBSWY3DPEHPK3PXP",
                "note": "Authorization: Bearer abc123def456",
            },
            "items": [
                {"cookie": "SESSION=xyz"},
                "scansphere-verify-0123456789abcdef",
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            ],
            "safe": "hello",
        }
    )
    assert cleaned["nested"]["api_key"] == REDACTED
    assert cleaned["nested"]["totp_secret"] == REDACTED
    assert "abc123def456" not in cleaned["nested"]["note"]
    assert cleaned["items"][0]["cookie"] == REDACTED
    assert cleaned["items"][1] == REDACTED
    assert cleaned["items"][2] == REDACTED
    assert cleaned["safe"] == "hello"
    assert AuditLog.__tablename__ == "audit_logs"
