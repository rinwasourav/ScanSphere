"""Celery task definitions for background scan execution."""

from __future__ import annotations

from celery.exceptions import SoftTimeLimitExceeded

from ..core.config import get_settings
from .celery_app import celery_app
from .runner import (
    RetryableScanError,
    _redis_cancel_requested,
    execute_scan_job,
    mark_job_timed_out,
)


@celery_app.task(
    name="scansphere.execute_scan",
    bind=True,
    acks_late=True,
    max_retries=2,
)
def execute_scan_task(self, scan_id: str, job_id: str) -> dict:
    """Executes an authorized scan job inside an isolated Celery worker."""
    settings = get_settings()
    attempt = self.request.retries + 1
    try:
        return execute_scan_job(
            scan_id,
            job_id,
            settings=settings,
            cancel_check=lambda sid: _redis_cancel_requested(settings.redis_url, sid),
            worker_id=str(getattr(self.request, "hostname", "") or "celery-worker"),
            attempt=attempt,
        )
    except SoftTimeLimitExceeded:
        mark_job_timed_out(scan_id, job_id, settings=settings)
        return {"status": "timed_out"}
    except RetryableScanError as exc:
        if self.request.retries < self.max_retries:
            countdown = min(30 * (2**self.request.retries), 300)
            raise self.retry(exc=exc, countdown=countdown) from exc
        return {"status": "failed", "reason": str(exc)}
