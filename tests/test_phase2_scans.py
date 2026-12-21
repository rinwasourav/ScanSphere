"""Phase 2 tests: scan management API, worker orchestration, lifecycle, cancellation, and retries."""

from __future__ import annotations

import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import Settings, get_settings
from app.core.rate_limit import SlidingWindowRateLimiter, get_rate_limiter
from app.database.base import Base
from app.database.session import create_db_engine, get_db
from app.main import create_app
from app.models.project import AuthorizationRecord, Target
from app.models.scan import Evidence, Finding, Scan, ScanJob
from app.services.email import InMemoryEmailSender, get_email_sender
from app.services.findings import persist_scan_findings
from app.services.scan_dispatch import InMemoryScanDispatcher, get_scan_dispatcher
from app.services.target_verification import VerificationResult, get_target_verifier
from app.workers.celery_app import celery_app
from app.workers.runner import RetryableScanError, execute_scan_job, mark_job_timed_out


def _make_env(tmp_path, **setting_overrides):
    db_path = tmp_path / "phase2.db"
    db_url = f"sqlite:///{db_path}"
    defaults = {
        "environment": "test",
        "deployment_mode": "cloud",
        "allow_private_targets": False,
        "database_url": db_url,
        "secret_key": "test-secret-key-that-is-well-over-32-chars-long!",
        "scan_max_allowed_pages": 25,
        "scan_max_allowed_requests": 100,
        "scan_max_allowed_duration": 300,
        "scan_max_allowed_threads": 4,
        "scan_min_request_delay": 0.25,
        "scan_default_max_retries": 2,
        "login_rate_limit_per_ip": 200,
        "login_rate_limit_per_email": 100,
        "verification_rate_limit_per_ip": 200,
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
    dispatcher = InMemoryScanDispatcher()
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
    app.dependency_overrides[get_scan_dispatcher] = lambda: dispatcher
    app.dependency_overrides[get_target_verifier] = lambda: {
        "dns_txt": lambda h, t: VerificationResult(True, "dns_txt", f"Verified {h}"),
        "http_file": lambda u, t, scope_policy: VerificationResult(True, "http_file", "Verified"),
    }
    return app, engine, session_local, email_sender, dispatcher, settings


def _auth(tokens: dict) -> dict[str, str]:
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _setup_org_and_target(
    client: TestClient,
    email_sender: InMemoryEmailSender,
    email: str,
    org_name: str,
    *,
    base_url: str = "https://app.example.com",
    verify_target: bool = True,
    authorize_target: bool = True,
) -> tuple[dict, str, str, str]:
    r = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "VeryStrongPassword123!",
            "full_name": "Tester",
            "organization_name": org_name,
        },
    )
    assert r.status_code == 201
    token = email_sender.sent[-1].metadata["token"]
    assert client.post("/api/v1/auth/verify-email", json={"token": token}).status_code == 200
    tok = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "VeryStrongPassword123!"},
    ).json()
    org_id = client.get("/api/v1/auth/me", headers=_auth(tok)).json()["memberships"][0][
        "organization_id"
    ]
    proj_id = client.post(
        "/api/v1/projects",
        json={"organization_id": org_id, "name": "Main App"},
        headers=_auth(tok),
    ).json()["id"]
    target_id = client.post(
        "/api/v1/targets",
        json={"project_id": proj_id, "name": "Web Target", "base_url": base_url},
        headers=_auth(tok),
    ).json()["id"]

    if verify_target:
        assert client.post(f"/api/v1/targets/{target_id}/verify", headers=_auth(tok)).status_code == 200
    if authorize_target:
        future = (datetime.now(UTC) + timedelta(days=30)).isoformat()
        assert (
            client.post(
                f"/api/v1/targets/{target_id}/authorizations",
                json={
                    "approver_name": "CISO",
                    "attested_permission": True,
                    "expires_at": future,
                },
                headers=_auth(tok),
            ).status_code
            == 201
        )
    return tok, org_id, proj_id, target_id


# ---------------------------------------------------------------------------
# 1. Migration 0003 & DB integrity constraints
# ---------------------------------------------------------------------------


def test_alembic_0003_upgrade_downgrade_and_composite_fks(tmp_path):
    db_path = tmp_path / "m0003.db"
    db_url = f"sqlite:///{db_path}"
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("prepend_sys_path", str(BACKEND_DIR))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    tables = set(inspect(engine).get_table_names())
    assert {"scans", "scan_jobs", "findings", "evidence"}.issubset(tables)
    engine.dispose()

    command.downgrade(cfg, "0002_phase1_1_hardening")
    engine = create_db_engine(db_url)
    tables_after = set(inspect(engine).get_table_names())
    assert {"scans", "scan_jobs", "findings", "evidence"}.isdisjoint(tables_after)
    engine.dispose()

    command.upgrade(cfg, "head")


def test_active_scan_uniqueness_and_cross_org_fk_constraints(tmp_path):
    app, engine, session_local, email_sender, _, _ = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            _, org_a, proj_a, targ_a = _setup_org_and_target(
                client, email_sender, "a@example.com", "Org A"
            )
            _, org_b, _, _ = _setup_org_and_target(
                client, email_sender, "b@example.com", "Org B"
            )

        with session_local() as db:
            # Cross-org scan mismatch must fail DB composite FK.
            db.add(
                Scan(
                    organization_id=org_b,
                    project_id=proj_a,
                    target_id=targ_a,
                    status="queued",
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()

            # Two concurrent active scans on the same target must fail partial unique index.
            db.add(
                Scan(organization_id=org_a, project_id=proj_a, target_id=targ_a, status="queued")
            )
            db.commit()
            db.add(
                Scan(organization_id=org_a, project_id=proj_a, target_id=targ_a, status="running")
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 2. Scan API validation, idempotency, RBAC, and tenant isolation
# ---------------------------------------------------------------------------


def test_scan_creation_rejects_unverified_unauthorized_and_duplicate_targets(tmp_path):
    app, engine, session_local, email_sender, dispatcher, _ = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            tok, _org_id, _proj, tid_unverified = _setup_org_and_target(
                client,
                email_sender,
                "owner@example.com",
                "Owner Org",
                verify_target=False,
                authorize_target=False,
            )
            assert (
                client.post(
                    "/api/v1/scans", json={"target_id": tid_unverified}, headers=_auth(tok)
                ).status_code
                == 403
            )

            # Verify ownership only (still missing written auth) -> rejected.
            assert (
                client.post(f"/api/v1/targets/{tid_unverified}/verify", headers=_auth(tok)).status_code
                == 200
            )
            assert (
                client.post(
                    "/api/v1/scans", json={"target_id": tid_unverified}, headers=_auth(tok)
                ).status_code
                == 403
            )

            # Add valid written authorization -> succeeds & clamps dangerous user config.
            future = (datetime.now(UTC) + timedelta(days=7)).isoformat()
            client.post(
                f"/api/v1/targets/{tid_unverified}/authorizations",
                json={"approver_name": "CISO", "attested_permission": True, "expires_at": future},
                headers=_auth(tok),
            )
            created = client.post(
                "/api/v1/scans",
                json={
                    "target_id": tid_unverified,
                    "profile": "low_impact",
                    "config": {
                        "max_pages": 500,
                        "max_requests": 9999,
                        "max_duration": 7200,
                        "threads": 20,
                        "delay": 0.0,
                    },
                },
                headers={**_auth(tok), "Idempotency-Key": "idem-001"},
            )
            assert created.status_code == 201
            scan = created.json()
            assert scan["status"] == "queued"
            assert scan["config"]["max_pages"] == 25
            assert scan["config"]["max_requests"] == 100
            assert scan["config"]["max_duration"] == 300
            assert scan["config"]["threads"] == 4
            assert scan["config"]["delay"] == 0.25
            assert len(dispatcher.enqueued) == 1

            # Idempotency retry returns same scan (200) without re-enqueuing.
            retry = client.post(
                "/api/v1/scans",
                json={"target_id": tid_unverified},
                headers={**_auth(tok), "Idempotency-Key": "idem-001"},
            )
            assert retry.status_code == 200
            assert retry.json()["id"] == scan["id"]
            assert len(dispatcher.enqueued) == 1

            # Duplicate active scan with different key -> 409 Conflict.
            dup = client.post(
                "/api/v1/scans",
                json={"target_id": tid_unverified},
                headers={**_auth(tok), "Idempotency-Key": "idem-002"},
            )
            assert dup.status_code == 409

            # Expired authorization blocks new scan after previous scan completes.
            with session_local() as db:
                s_row = db.get(Scan, scan["id"])
                assert s_row is not None
                s_row.status = "completed"
                auth_row = db.scalar(select(AuthorizationRecord))
                assert auth_row is not None
                auth_row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
                db.commit()

            assert (
                client.post(
                    "/api/v1/scans", json={"target_id": tid_unverified}, headers=_auth(tok)
                ).status_code
                == 403
            )
    finally:
        engine.dispose()


def test_scans_and_findings_rbac_and_cross_tenant_isolation(tmp_path):
    app, engine, _session_local, email_sender, _, _ = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            tok_a, org_a, _, targ_a = _setup_org_and_target(
                client, email_sender, "adma@example.com", "Org A"
            )
            tok_b, _, _, _ = _setup_org_and_target(
                client, email_sender, "admb@example.com", "Org B"
            )
            tok_viewer, _, _, _ = _setup_org_and_target(
                client, email_sender, "view@example.com", "Viewer Personal"
            )
            client.post(
                f"/api/v1/organizations/{org_a}/members",
                json={"email": "view@example.com", "role": "viewer"},
                headers=_auth(tok_a),
            )

            scan_id = client.post(
                "/api/v1/scans", json={"target_id": targ_a}, headers=_auth(tok_a)
            ).json()["id"]

            # Viewer can read scans/jobs, cannot create or cancel scans.
            assert client.get(f"/api/v1/scans/{scan_id}", headers=_auth(tok_viewer)).status_code == 200
            assert (
                client.get(f"/api/v1/scans/{scan_id}/jobs", headers=_auth(tok_viewer)).status_code
                == 200
            )
            assert (
                client.post("/api/v1/scans", json={"target_id": targ_a}, headers=_auth(tok_viewer))
                .status_code
                == 403
            )
            assert (
                client.post(f"/api/v1/scans/{scan_id}/cancel", headers=_auth(tok_viewer)).status_code
                == 403
            )

            # Tenant B cannot see or cancel Tenant A's scan/jobs.
            assert client.get(f"/api/v1/scans/{scan_id}", headers=_auth(tok_b)).status_code == 404
            assert (
                client.get(f"/api/v1/scans/{scan_id}/jobs", headers=_auth(tok_b)).status_code == 404
            )
            assert (
                client.post(f"/api/v1/scans/{scan_id}/cancel", headers=_auth(tok_b)).status_code == 404
            )
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 3. Worker security revalidation, cancellation, retries, timeout & idempotency
# ---------------------------------------------------------------------------


def test_worker_aborts_if_authorization_revoked_while_queued(tmp_path):
    app, engine, session_local, email_sender, dispatcher, settings = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            tok, _, _, targ_id = _setup_org_and_target(
                client, email_sender, "rev@example.com", "Rev Org"
            )
            scan_id = client.post(
                "/api/v1/scans", json={"target_id": targ_id}, headers=_auth(tok)
            ).json()["id"]
            job_id = dispatcher.enqueued[0][1]

        # Revoke authorization AFTER enqueueing.
        with session_local() as db:
            auth_row = db.scalar(select(AuthorizationRecord))
            assert auth_row is not None
            auth_row.revoked_at = datetime.now(UTC)
            db.commit()

        called = False

        def _should_not_run(*_args):
            nonlocal called
            called = True
            return {"findings": []}

        res = execute_scan_job(
            scan_id,
            job_id,
            session_factory=session_local,
            settings=settings,
            scanner_fn=_should_not_run,
        )
        assert res["status"] == "failed"
        assert called is False
        with session_local() as db:
            assert db.get(Scan, scan_id).status == "failed"
            assert db.get(ScanJob, job_id).status == "failed"
    finally:
        engine.dispose()


def test_worker_blocks_private_target_in_cloud_mode(tmp_path):
    app, engine, session_local, email_sender, dispatcher, settings = _make_env(
        tmp_path, deployment_mode="cloud", allow_private_targets=False
    )
    try:
        with TestClient(app) as client:
            tok, _, _, targ_id = _setup_org_and_target(
                client, email_sender, "ssrf@example.com", "SSRF Org"
            )
            scan_id = client.post(
                "/api/v1/scans", json={"target_id": targ_id}, headers=_auth(tok)
            ).json()["id"]
            job_id = dispatcher.enqueued[0][1]

        # Simulate target URL mutating to metadata IP in DB before worker starts.
        with session_local() as db:
            t = db.get(Target, targ_id)
            assert t is not None
            t.base_url = "http://169.254.169.254/latest/meta-data/"
            db.commit()

        res = execute_scan_job(
            scan_id,
            job_id,
            session_factory=session_local,
            settings=settings,
            scanner_fn=lambda *_: pytest.fail("Scanner must not execute for private IP in cloud mode"),
        )
        assert res["status"] == "failed"
        assert "scope" in res["reason"].lower()
    finally:
        engine.dispose()


def test_queued_and_running_scan_cancellation(tmp_path):
    app, engine, session_local, email_sender, dispatcher, settings = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            tok, _, _, targ_id = _setup_org_and_target(
                client, email_sender, "can@example.com", "Cancel Org"
            )
            # 1) Queued cancellation transitions directly to 'cancelled'; worker never runs.
            s1 = client.post(
                "/api/v1/scans", json={"target_id": targ_id}, headers=_auth(tok)
            ).json()["id"]
            j1 = dispatcher.enqueued[-1][1]
            c1 = client.post(f"/api/v1/scans/{s1}/cancel", headers=_auth(tok))
            assert c1.status_code == 200
            assert c1.json()["status"] == "cancelled"
            assert dispatcher.cancelled[-1][0] == s1

            r1 = execute_scan_job(
                s1,
                j1,
                session_factory=session_local,
                settings=settings,
                scanner_fn=lambda *_: pytest.fail("Cancelled scan must not run"),
            )
            assert r1["status"] == "cancelled"

            # 2) Running cancellation returns 202 'cancelling' (NOT falsely 'cancelled'),
            #    and worker confirms terminal 'cancelled'.
            s2 = client.post(
                "/api/v1/scans", json={"target_id": targ_id}, headers=_auth(tok)
            ).json()["id"]
            j2 = dispatcher.enqueued[-1][1]
            started = threading.Event()

            def _slow_scanner(target, scan, policy, cancel_event, progress_cb):
                started.set()
                for _ in range(40):
                    if cancel_event.is_set():
                        return {"findings": [], "cancelled": True, "pages_crawled": 1}
                    time.sleep(0.05)
                return {"findings": [], "cancelled": False, "pages_crawled": 1}

            worker_result: dict = {}

            def _run_worker():
                worker_result.update(
                    execute_scan_job(
                        s2,
                        j2,
                        session_factory=session_local,
                        settings=settings,
                        scanner_fn=_slow_scanner,
                        dns_resolver=lambda h, p: ["93.184.216.34"],
                    )
                )

            wt = threading.Thread(target=_run_worker)
            wt.start()
            assert started.wait(timeout=3.0)

            c2 = client.post(f"/api/v1/scans/{s2}/cancel", headers=_auth(tok))
            assert c2.status_code == 202
            assert c2.json()["status"] == "cancelling"

            wt.join(timeout=5.0)
            assert worker_result["status"] == "cancelled"
            assert client.get(f"/api/v1/scans/{s2}", headers=_auth(tok)).json()["status"] == "cancelled"
    finally:
        engine.dispose()


def test_worker_retry_exhaustion_timeout_and_idempotency(tmp_path):
    app, engine, session_local, email_sender, dispatcher, settings = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            tok, _, _, targ_id = _setup_org_and_target(
                client, email_sender, "retry@example.com", "Retry Org"
            )
            s1 = client.post(
                "/api/v1/scans", json={"target_id": targ_id}, headers=_auth(tok)
            ).json()["id"]
            j1 = dispatcher.enqueued[-1][1]

        def _transient(*_args):
            raise RetryableScanError("temporary upstream reset")

        # Attempt 1 within max_retries -> marks 'retrying' and re-raises for Celery retry.
        with pytest.raises(RetryableScanError):
            execute_scan_job(
                s1,
                j1,
                session_factory=session_local,
                settings=settings,
                scanner_fn=_transient,
                dns_resolver=lambda h, p: ["93.184.216.34"],
                attempt=1,
            )
        with session_local() as db:
            assert db.get(ScanJob, j1).status == "retrying"

        # Attempt 2 succeeds -> completed!
        ok = execute_scan_job(
            s1,
            j1,
            session_factory=session_local,
            settings=settings,
            scanner_fn=lambda *_: {"findings": [], "pages_crawled": 2, "endpoints_discovered": 3, "requests_sent": 5},
            dns_resolver=lambda h, p: ["93.184.216.34"],
            attempt=2,
        )
        assert ok["status"] == "completed"

        # Duplicate redelivery of completed task is an idempotent no-op.
        dup = execute_scan_job(
            s1,
            j1,
            session_factory=session_local,
            settings=settings,
            scanner_fn=lambda *_: pytest.fail("Completed scan must not re-run on duplicate delivery"),
            attempt=1,
        )
        assert dup["status"] == "completed" and dup["idempotent"] is True

        # Timeout marks scan failed and job timed_out cleanly.
        with TestClient(app) as client:
            s2 = client.post(
                "/api/v1/scans", json={"target_id": targ_id}, headers=_auth(tok)
            ).json()["id"]
            j2 = dispatcher.enqueued[-1][1]
        mark_job_timed_out(s2, j2, session_factory=session_local, settings=settings)
        with session_local() as db:
            assert db.get(Scan, s2).status == "failed"
            assert db.get(ScanJob, j2).status == "timed_out"
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 4. Finding deduplication, lifecycle tracking & evidence redaction
# ---------------------------------------------------------------------------


def test_finding_lifecycle_deduplication_and_evidence_redaction(tmp_path):
    app, engine, session_local, email_sender, _, _ = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            tok, org_id, proj_id, targ_id = _setup_org_and_target(
                client, email_sender, "life@example.com", "Life Org"
            )

            sqli_raw = {
                "title": "SQL Injection (SQLi)",
                "severity": "CRITICAL",
                "confidence": "medium",
                "verification_status": "needs_verification",
                "cvss_score": 9.8,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "cvss_source": "representative",
                "url": "https://app.example.com/search?id=1&api_key=RAW_API_SECRET",
                "method": "GET",
                "parameter": "id",
                "description": "SQL error observed. password=LeakPassword123",
                "remediation": "Use parameterized queries.",
                "curl_poc": "curl -H 'Cookie: SID=RAW_COOKIE_VAL' -H 'Authorization: Bearer RAW_JWT_VAL' 'https://app.example.com/search'",
                "evidence": {
                    "url": "https://app.example.com/search?id=1&token=RAW_QUERY_TOKEN",
                    "method": "GET",
                    "parameter": "id",
                    "verification_method": "error_signature",
                    "indicator": "MySQL syntax error",
                    "snippet": "syntax error near '",
                    "request_headers": {"Cookie": "SID=RAW_COOKIE_VAL", "Accept": "text/html"},
                    "cookies_present": True,
                },
            }

            def _run_scan_with(findings: list, profile: str = "low_impact") -> str:
                with session_local() as db:
                    s = Scan(
                        organization_id=org_id,
                        project_id=proj_id,
                        target_id=targ_id,
                        profile=profile,
                        status="completed",
                    )
                    db.add(s)
                    db.flush()
                    persist_scan_findings(db, s, findings, complete_scan=True)
                    db.commit()
                    return s.id

            # Scan 1: new finding + strict evidence redaction check.
            _run_scan_with([sqli_raw])
            findings_list = client.get("/api/v1/findings", headers=_auth(tok)).json()
            assert len(findings_list) == 1
            fid = findings_list[0]["id"]
            assert findings_list[0]["lifecycle_status"] == "new"

            detail = client.get(f"/api/v1/findings/{fid}", headers=_auth(tok)).json()
            serialized = str(detail)
            for secret in ("RAW_COOKIE_VAL", "RAW_JWT_VAL", "RAW_QUERY_TOKEN", "RAW_API_SECRET", "LeakPassword123"):
                assert secret not in serialized, f"Secret '{secret}' leaked into persisted finding/evidence!"
            assert len(detail["evidence_items"]) == 1

            # Scan 2: same finding -> 'existing' (no duplicate row!).
            _run_scan_with([sqli_raw])
            findings_list = client.get("/api/v1/findings", headers=_auth(tok)).json()
            assert len(findings_list) == 1
            assert findings_list[0]["lifecycle_status"] == "existing"

            # Passive scan without active SQLi must NOT falsely mark SQLi fixed.
            _run_scan_with([], profile="passive")
            assert client.get(f"/api/v1/findings/{fid}", headers=_auth(tok)).json()["lifecycle_status"] == "existing"

            # Scan 3 (active) without SQLi -> 'fixed'.
            _run_scan_with([], profile="low_impact")
            fixed_view = client.get(f"/api/v1/findings/{fid}", headers=_auth(tok)).json()
            assert fixed_view["lifecycle_status"] == "fixed"
            assert fixed_view["resolved_at"] is not None

            # Scan 4 finds SQLi again -> 'reopened'.
            _run_scan_with([sqli_raw], profile="low_impact")
            reopened = client.get(f"/api/v1/findings/{fid}", headers=_auth(tok)).json()
            assert reopened["lifecycle_status"] == "reopened"
            assert reopened["resolved_at"] is None

            # Analyst marks 'accepted_risk'; Scan 5 still finding it preserves 'accepted_risk'.
            patched = client.patch(
                f"/api/v1/findings/{fid}",
                json={"lifecycle_status": "accepted_risk"},
                headers=_auth(tok),
            )
            assert patched.status_code == 200
            _run_scan_with([sqli_raw], profile="low_impact")
            assert client.get(f"/api/v1/findings/{fid}", headers=_auth(tok)).json()["lifecycle_status"] == "accepted_risk"

            with session_local() as db:
                assert len(db.scalars(select(Finding)).all()) == 1
                assert len(db.scalars(select(Evidence)).all()) == 4
    finally:
        engine.dispose()


def test_worker_integrates_real_webscanner_against_live_server(tmp_path, live_server):
    """End-to-end Phase 2 self-hosted scan running the hardened webscanner engine."""
    app, engine, session_local, email_sender, dispatcher, settings = _make_env(
        tmp_path, deployment_mode="self_hosted", allow_private_targets=True
    )
    try:
        with TestClient(app) as client:
            tok, _, _, targ_id = _setup_org_and_target(
                client, email_sender, "e2e@example.com", "Self Hosted", base_url=live_server
            )
            scan_id = client.post(
                "/api/v1/scans",
                json={
                    "target_id": targ_id,
                    "profile": "passive",
                    "config": {"max_pages": 3, "max_requests": 20, "delay": 0.0},
                },
                headers=_auth(tok),
            ).json()["id"]
            job_id = dispatcher.enqueued[0][1]

        res = execute_scan_job(
            scan_id,
            job_id,
            session_factory=session_local,
            settings=settings,
        )
        assert res["status"] == "completed"

        with TestClient(app) as client:
            scan_out = client.get(f"/api/v1/scans/{scan_id}", headers=_auth(tok)).json()
            assert scan_out["status"] == "completed"
            assert scan_out["pages_crawled"] >= 1
            findings = client.get(f"/api/v1/scans/{scan_id}/findings", headers=_auth(tok)).json()
            assert len(findings) >= 1
    finally:
        engine.dispose()


def test_celery_app_uses_safe_json_only_serialization():
    assert celery_app.conf.task_serializer == "json"
    assert celery_app.conf.result_serializer == "json"
    assert list(celery_app.conf.accept_content) == ["json"]
    assert celery_app.conf.task_acks_late is True
    assert celery_app.conf.worker_prefetch_multiplier == 1
