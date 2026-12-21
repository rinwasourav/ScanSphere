"""Live Redis 7 + Celery worker integration tests (Phase 2).

Skipped when ``SCANSPHERE_TEST_REDIS_URL`` is unset; fails loudly when
``SCANSPHERE_REQUIRE_REDIS=1`` (CI mode).
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import redis
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import get_settings
from app.database.session import create_db_engine
from app.models.organization import Organization
from app.models.project import AuthorizationRecord, Project, Target
from app.models.scan import Scan, ScanJob
from app.services.scan_dispatch import CANCEL_KEY_PREFIX, CeleryScanDispatcher
from app.workers.celery_app import celery_app
from app.workers.runner import _redis_cancel_requested
from app.workers.tasks import execute_scan_task

REDIS_URL = os.environ.get("SCANSPHERE_TEST_REDIS_URL", "")
PG_URL = os.environ.get("SCANSPHERE_TEST_DATABASE_URL", "")
REQUIRE_REDIS = os.environ.get("SCANSPHERE_REQUIRE_REDIS", "").lower() in ("1", "true", "yes")


@pytest.fixture
def redis_url() -> str:
    if not REDIS_URL:
        if REQUIRE_REDIS:
            pytest.fail("SCANSPHERE_TEST_REDIS_URL must be set when SCANSPHERE_REQUIRE_REDIS=1.")
        pytest.skip("SCANSPHERE_TEST_REDIS_URL not set; skipping live Redis test.")
    client = redis.Redis.from_url(REDIS_URL, socket_timeout=2.0)
    assert client.ping() is True
    yield REDIS_URL
    client.close()


def test_redis_cancel_flag_propagation(redis_url: str):
    scan_id = f"test-scan-{uuid.uuid4()}"
    dispatcher = CeleryScanDispatcher(redis_url=redis_url)
    assert _redis_cancel_requested(redis_url, scan_id) is False

    dispatcher.request_cancel(scan_id, celery_task_id=None)
    assert _redis_cancel_requested(redis_url, scan_id) is True

    client = redis.Redis.from_url(redis_url, socket_timeout=2.0)
    ttl = client.ttl(f"{CANCEL_KEY_PREFIX}{scan_id}")
    assert ttl > 0
    client.delete(f"{CANCEL_KEY_PREFIX}{scan_id}")
    client.close()


def test_celery_broker_connectivity_and_json_queue_routing(redis_url: str):
    celery_app.conf.broker_url = redis_url
    celery_app.conf.result_backend = redis_url
    with celery_app.connection_for_write() as conn:
        conn.ensure_connection(max_retries=2)
        assert conn.connected is True

    assert celery_app.conf.task_serializer == "json"
    assert celery_app.conf.result_serializer == "json"
    assert celery_app.conf.accept_content == ["json"]


def test_live_celery_worker_executes_task_and_enforces_idempotency(redis_url: str):
    """Dispatches a real Celery task through Redis 7 to a live worker subprocess.

    Also verifies that duplicate task delivery of the same completed scan is
    an idempotent no-op, and that worker scope validation blocks private IPs
    in cloud mode.
    """
    if not PG_URL:
        pytest.skip("SCANSPHERE_TEST_DATABASE_URL not set; skipping end-to-end Celery+PG test.")

    get_settings.cache_clear()
    engine = create_db_engine(PG_URL)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    suffix = uuid.uuid4().hex[:8]
    org_id = f"cel-org-{suffix}"
    proj_id = f"cel-proj-{suffix}"
    targ_id = f"cel-targ-{suffix}"
    scan_id = f"cel-scan-{suffix}"
    job_id = f"cel-job-{suffix}"
    now = datetime.now(UTC)

    with session_local() as db:
        db.add(Organization(id=org_id, name=f"Celery Org {suffix}", slug=f"celery-org-{suffix}"))
        db.flush()
        db.add(Project(id=proj_id, organization_id=org_id, name="Celery Project"))
        db.flush()
        db.add(
            Target(
                id=targ_id,
                organization_id=org_id,
                project_id=proj_id,
                name="Blocked Loopback",
                # Uses a restricted loopback URL so the live worker must abort via
                # ScopePolicy revalidation without making any outbound internet request.
                base_url="http://127.0.0.1:9999/",
                hostname="127.0.0.1",
                verification_token=f"scansphere-verify-{suffix}",
                verification_status="verified",
                verified_at=now,
                status="verified",
            )
        )
        db.flush()
        db.add(
            AuthorizationRecord(
                id=f"cel-auth-{suffix}",
                organization_id=org_id,
                target_id=targ_id,
                approver_name="CI Security",
                attested_permission=True,
                expires_at=now + timedelta(days=1),
            )
        )
        db.flush()
        db.add(
            Scan(
                id=scan_id,
                organization_id=org_id,
                project_id=proj_id,
                target_id=targ_id,
                profile="passive",
                status="queued",
                config={"max_pages": 1, "max_requests": 5, "max_duration": 30, "delay": 0.1},
            )
        )
        db.flush()
        db.add(ScanJob(id=job_id, organization_id=org_id, scan_id=scan_id, status="queued"))
        db.commit()

    worker_env = os.environ.copy()
    worker_env["SCANSPHERE_DATABASE_URL"] = PG_URL
    worker_env["SCANSPHERE_REDIS_URL"] = redis_url
    worker_env["SCANSPHERE_DEPLOYMENT_MODE"] = "cloud"
    worker_env["SCANSPHERE_ALLOW_PRIVATE_TARGETS"] = "false"

    celery_app.conf.broker_url = redis_url
    celery_app.conf.result_backend = redis_url

    worker_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "celery",
            "-A",
            "app.workers.celery_app:celery_app",
            "worker",
            "--loglevel=info",
            "--queues=scans",
            "--concurrency=1",
            "--pool=solo",
            "--without-gossip",
            "--without-mingle",
            "-n",
            f"ci-worker-{suffix}@%h",
        ],
        cwd=str(BACKEND_DIR),
        env=worker_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        # Give the solo worker a brief moment to subscribe to the Redis queue.
        time.sleep(2.5)

        # 1. Dispatch real task over Redis -> worker revalidates scope & blocks 127.0.0.1!
        res1 = execute_scan_task.apply_async(args=[scan_id, job_id], queue="scans")
        out1 = res1.get(timeout=20)
        assert out1["status"] == "failed"
        assert "scope" in out1["reason"].lower()

        with session_local() as db:
            scan_row = db.get(Scan, scan_id)
            job_row = db.get(ScanJob, job_id)
            assert scan_row is not None and scan_row.status == "failed"
            assert job_row is not None and job_row.status == "failed"

        # 2. Duplicate delivery of the terminal scan_id must be an idempotent no-op.
        res2 = execute_scan_task.apply_async(args=[scan_id, job_id], queue="scans")
        out2 = res2.get(timeout=20)
        assert out2["status"] == "failed"
        assert out2.get("idempotent") is True
    finally:
        worker_proc.terminate()
        try:
            worker_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            worker_proc.kill()
        engine.dispose()
