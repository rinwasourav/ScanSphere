"""Hardened Celery application configuration using Redis broker/result backend."""

from __future__ import annotations

from celery import Celery

from ..core.config import get_settings


def create_celery_app() -> Celery:
    settings = get_settings()
    app = Celery(
        "scansphere",
        broker=settings.redis_url,
        backend=settings.redis_url,
        include=["app.workers.tasks"],
    )
    app.conf.update(
        # JSON-only serialization prevents insecure pickle deserialization (RCE).
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        # Reliability & fairness for long-running scan jobs.
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        task_track_started=True,
        # Bounded task execution timeouts & result TTL.
        task_soft_time_limit=settings.celery_task_soft_time_limit,
        task_time_limit=settings.celery_task_time_limit,
        result_expires=86400,
        # Broker safety.
        broker_connection_retry_on_startup=True,
        timezone="UTC",
        enable_utc=True,
        # Route scan tasks strictly onto the dedicated scans queue.
        task_routes={"scansphere.execute_scan": {"queue": "scans"}},
        task_default_queue="scans",
    )
    return app


celery_app = create_celery_app()
