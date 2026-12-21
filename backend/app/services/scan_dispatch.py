"""Pluggable scan job dispatcher (Celery + Redis in prod, in-memory in tests)."""

from __future__ import annotations

import logging
from typing import Protocol

from ..core.config import get_settings

log = logging.getLogger("scansphere.dispatch")

CANCEL_KEY_PREFIX = "scansphere:cancel:"
CANCEL_KEY_TTL_SECONDS = 86400


class ScanDispatcher(Protocol):
    def enqueue(self, scan_id: str, job_id: str) -> str | None: ...

    def request_cancel(self, scan_id: str, celery_task_id: str | None) -> None: ...


class CeleryScanDispatcher:
    """Dispatches scan tasks to Redis-backed Celery workers and signals cancellation."""

    def __init__(self, redis_url: str | None = None) -> None:
        self._redis_url = redis_url or get_settings().redis_url

    def enqueue(self, scan_id: str, job_id: str) -> str | None:
        from ..workers.tasks import execute_scan_task

        async_result = execute_scan_task.apply_async(
            args=[scan_id, job_id],
            queue="scans",
        )
        return str(async_result.id)

    def request_cancel(self, scan_id: str, celery_task_id: str | None) -> None:
        try:
            import redis

            client = redis.Redis.from_url(self._redis_url, socket_timeout=2.0)
            client.setex(f"{CANCEL_KEY_PREFIX}{scan_id}", CANCEL_KEY_TTL_SECONDS, "1")
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not write Redis cancel flag for scan %s: %s", scan_id, exc)

        if celery_task_id:
            try:
                from ..workers.celery_app import celery_app

                celery_app.control.revoke(celery_task_id, terminate=True, signal="SIGTERM")
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not revoke Celery task %s: %s", celery_task_id, exc)


class InMemoryScanDispatcher:
    """Test dispatcher capturing enqueued jobs and cancellation signals without Redis."""

    def __init__(self) -> None:
        self.enqueued: list[tuple[str, str, str]] = []
        self.cancelled: list[tuple[str, str | None]] = []
        self._counter = 0

    def enqueue(self, scan_id: str, job_id: str) -> str:
        self._counter += 1
        task_id = f"inmem-task-{self._counter}"
        self.enqueued.append((scan_id, job_id, task_id))
        return task_id

    def request_cancel(self, scan_id: str, celery_task_id: str | None) -> None:
        self.cancelled.append((scan_id, celery_task_id))

    def clear(self) -> None:
        self.enqueued.clear()
        self.cancelled.clear()


_default_dispatcher: ScanDispatcher = CeleryScanDispatcher()


def get_scan_dispatcher() -> ScanDispatcher:
    return _default_dispatcher
