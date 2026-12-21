"""Live Redis 7 integration tests for Celery orchestration & cancellation flags (Phase 2).

Skipped when ``SCANSPHERE_TEST_REDIS_URL`` is unset; fails loudly when
``SCANSPHERE_REQUIRE_REDIS=1`` (CI mode).
"""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

import pytest
import redis

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.scan_dispatch import CANCEL_KEY_PREFIX, CeleryScanDispatcher
from app.workers.celery_app import celery_app
from app.workers.runner import _redis_cancel_requested

REDIS_URL = os.environ.get("SCANSPHERE_TEST_REDIS_URL", "")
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
