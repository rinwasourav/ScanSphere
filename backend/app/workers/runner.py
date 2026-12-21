"""Isolated scan execution runner with pre-flight auth/scope revalidation and cancellation.

Never trusts queued parameters blindly: revalidates target ownership, active
written authorization, ScopePolicy, and DNS resolution immediately before
starting the hardened Phase 0 ``webscanner`` engine.
"""

from __future__ import annotations

import logging
import socket
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlparse

import requests
from sqlalchemy.orm import Session, sessionmaker

from webscanner.analyzer import VulnerabilityAnalyzer
from webscanner.config import DEFAULT_USER_AGENT, FUZZABLE_INPUT_TYPES
from webscanner.crawler import WebCrawler
from webscanner.scope import ScopePolicy, ScopeViolationError
from webscanner.transport import SafeHTTPClient

from ..core.config import Settings, get_settings
from ..database.session import create_db_engine
from ..models.project import Target
from ..models.scan import TERMINAL_SCAN_STATUSES, Scan, ScanJob
from ..services.audit import record_audit_event
from ..services.findings import persist_scan_findings
from ..services.scan_dispatch import CANCEL_KEY_PREFIX
from ..services.target_verification import evaluate_scan_eligibility

log = logging.getLogger("scansphere.worker")

ScannerEngineFunc = Callable[
    [Target, Scan, ScopePolicy, threading.Event, Callable[[int, str], None]],
    dict[str, Any],
]


class RetryableScanError(RuntimeError):
    """Transient worker failure eligible for bounded Celery retry."""


def _default_worker_session_factory(settings: Settings) -> sessionmaker[Session]:
    """Prefers dedicated least-privilege worker DB credentials when configured."""
    db_url = settings.worker_database_url or settings.database_url
    engine = create_db_engine(db_url)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _redis_cancel_requested(redis_url: str, scan_id: str) -> bool:
    try:
        import redis

        client = redis.Redis.from_url(redis_url, socket_timeout=1.0)
        return bool(client.exists(f"{CANCEL_KEY_PREFIX}{scan_id}"))
    except Exception:  # noqa: BLE001
        return False


def _build_base_form_data(inputs: list[dict]) -> dict:
    data: dict = {}
    for inp in inputs:
        name = inp["name"]
        value = inp.get("value", "")
        if name in data:
            if isinstance(data[name], list):
                data[name].append(value)
            else:
                data[name] = [data[name], value]
        else:
            data[name] = value
    return data


def _audit_single_param(
    analyzer: VulnerabilityAnalyzer,
    action: str,
    method: str,
    base_data: dict,
    param_name: str,
    cancel_event: threading.Event,
) -> None:
    if cancel_event.is_set():
        return
    analyzer.scan_for_sqli(action, method, base_data, param_name)
    if cancel_event.is_set():
        return
    analyzer.scan_for_xss(action, method, base_data, param_name)
    if cancel_event.is_set():
        return
    analyzer.scan_for_command_injection(action, method, base_data, param_name)
    if cancel_event.is_set():
        return
    analyzer.scan_for_open_redirect(action, method, base_data, param_name)
    if cancel_event.is_set():
        return
    analyzer.scan_for_lfi(action, method, base_data, param_name)


def run_webscanner_engine(
    target: Target,
    scan: Scan,
    scope_policy: ScopePolicy,
    cancel_event: threading.Event,
    progress_cb: Callable[[int, str], None],
) -> dict[str, Any]:
    """Executes the hardened Phase 0 scanner engine strictly within scope and budgets."""
    cfg = scan.config or {}
    max_pages = int(cfg.get("max_pages", 15))
    max_requests = int(cfg.get("max_requests", 300))
    max_duration = float(cfg.get("max_duration", 600))
    delay = float(cfg.get("delay", 0.2))
    threads = int(cfg.get("threads", 3))

    session = requests.Session()
    session.trust_env = False
    session.headers.update({"User-Agent": DEFAULT_USER_AGENT})
    delay_state = {"current": delay}

    http_client = SafeHTTPClient(
        session,
        scope_policy,
        delay_state=delay_state,
        max_requests=max_requests,
        max_duration=max_duration,
        cancel_event=cancel_event,
    )

    try:
        progress_cb(10, "crawling")
        crawler = WebCrawler(
            target.base_url,
            session,
            delay_state=delay_state,
            scope_policy=scope_policy,
            http_client=http_client,
            cancel_event=cancel_event,
        )
        discovered_pages, discovered_forms = crawler.run(max_pages=max_pages)

        if cancel_event.is_set():
            return {
                "findings": [],
                "pages_crawled": len(discovered_pages),
                "endpoints_discovered": len(crawler.discovered_endpoints),
                "requests_sent": http_client.request_count,
                "cancelled": True,
            }

        progress_cb(45, "auditing")
        analyzer = VulnerabilityAnalyzer(
            session,
            delay_state=delay_state,
            scope_policy=scope_policy,
            http_client=http_client,
            scan_profile=scan.profile,
            cancel_event=cancel_event,
        )

        if scan.profile != "passive":
            tasks: list[tuple[str, str, dict, str]] = []
            for form in discovered_forms:
                base_data = _build_base_form_data(form["inputs"])
                seen_fields: set[str] = set()
                for inp in form["inputs"]:
                    fname = inp["name"]
                    if inp["type"] in FUZZABLE_INPUT_TYPES and fname not in seen_fields:
                        seen_fields.add(fname)
                        tasks.append((form["action"], form["method"], base_data, fname))

            for ep in crawler.discovered_endpoints:
                if ep["param_names"]:
                    parsed_ep = urlparse(ep["url"])
                    clean_url = parsed_ep._replace(query="", fragment="").geturl()
                    base_data = {
                        k: v for k, v in parse_qsl(parsed_ep.query, keep_blank_values=True) if k
                    }
                    for pname in ep["param_names"]:
                        task = (clean_url, ep["method"].lower(), base_data, pname)
                        if task not in tasks:
                            tasks.append(task)

            if tasks:
                with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
                    futures = [
                        pool.submit(
                            _audit_single_param,
                            analyzer,
                            action,
                            method,
                            base_data,
                            pname,
                            cancel_event,
                        )
                        for action, method, base_data, pname in tasks
                    ]
                    for fut in as_completed(futures):
                        fut.result()

        progress_cb(80, "passive_checks")
        for page_url in discovered_pages:
            if cancel_event.is_set():
                break
            analyzer.scan_page(page_url)

        return {
            "findings": analyzer.findings,
            "pages_crawled": len(discovered_pages),
            "endpoints_discovered": len(crawler.discovered_endpoints),
            "requests_sent": http_client.request_count,
            "cancelled": cancel_event.is_set(),
        }
    finally:
        http_client.close()


def _sanitize_error_message(exc: Exception) -> str:
    # Keep worker error messages bounded and free of raw tracebacks/secrets.
    msg = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
    return msg[:300]


def execute_scan_job(
    scan_id: str,
    job_id: str,
    *,
    session_factory: sessionmaker[Session] | None = None,
    settings: Settings | None = None,
    scanner_fn: ScannerEngineFunc | None = None,
    cancel_check: Callable[[str], bool] | None = None,
    dns_resolver: Callable[[str, int], list[str]] | None = None,
    worker_id: str | None = None,
    attempt: int = 1,
) -> dict[str, Any]:
    """Executes one ScanJob safely with idempotency, revalidation, and terminal states."""
    cfg = settings or get_settings()
    factory = session_factory or _default_worker_session_factory(cfg)
    engine_fn = scanner_fn or run_webscanner_engine
    eff_worker_id = worker_id or socket.gethostname()

    # 1. Load & validate records; guarantee idempotency for duplicate task deliveries.
    with factory() as db:
        scan = db.get(Scan, scan_id)
        job = db.get(ScanJob, job_id)
        if scan is None or job is None or scan.organization_id != job.organization_id:
            return {"status": "ignored", "reason": "scan_or_job_not_found"}

        if scan.status in TERMINAL_SCAN_STATUSES:
            # Idempotent no-op when Celery redelivers an already-finished task.
            return {"status": scan.status, "idempotent": True}

        if scan.status == "running" and job.status == "running" and attempt == 1:
            return {"status": "running", "idempotent": True}

        now = datetime.now(UTC)
        ext_cancelled = cancel_check(scan_id) if cancel_check else False
        if scan.status == "cancelling" or scan.cancel_requested_at is not None or ext_cancelled:
            scan.status = "cancelled"
            scan.current_stage = "cancelled"
            scan.completed_at = now
            job.status = "cancelled"
            job.finished_at = now
            record_audit_event(
                db,
                action="scan.cancelled_before_start",
                organization_id=scan.organization_id,
                resource_type="scan",
                resource_id=scan.id,
            )
            db.commit()
            return {"status": "cancelled"}

        target = db.get(Target, scan.target_id)
        if target is None or target.organization_id != scan.organization_id:
            scan.status = "failed"
            scan.current_stage = "invalid_target"
            scan.error_message = "Target record is missing or belongs to another organization."
            scan.completed_at = now
            job.status = "failed"
            job.error_message = scan.error_message
            job.finished_at = now
            db.commit()
            return {"status": "failed", "reason": scan.error_message}

        # 2. Revalidate ownership verification & active written authorization immediately before scanning.
        eligible, _own_ok, _auth_ok, reasons = evaluate_scan_eligibility(db, target, now=now)
        if not eligible:
            err = "Authorization revalidation failed: " + " ".join(reasons)
            scan.status = "failed"
            scan.current_stage = "authorization_failed"
            scan.error_message = err
            scan.completed_at = now
            job.status = "failed"
            job.error_message = err
            job.finished_at = now
            record_audit_event(
                db,
                action="scan.authorization_revalidation_failed",
                organization_id=scan.organization_id,
                resource_type="scan",
                resource_id=scan.id,
                details={"reasons": reasons},
            )
            db.commit()
            return {"status": "failed", "reason": err}

        # 3. Revalidate ScopePolicy & DNS resolution right before launching the engine.
        try:
            policy = ScopePolicy.from_target(
                target.base_url,
                allow_subdomains=target.allow_subdomains,
                path_prefix=target.path_prefix,
                allow_private_ips=cfg.allow_private_targets,
                resolver=dns_resolver,
            )
            policy.validate_url(target.base_url, resolve_dns=True)
        except ScopeViolationError as exc:
            err = f"Scope/DNS revalidation failed: {exc}"
            scan.status = "failed"
            scan.current_stage = "scope_blocked"
            scan.error_message = err
            scan.completed_at = now
            job.status = "failed"
            job.error_message = err
            job.finished_at = now
            record_audit_event(
                db,
                action="scan.scope_blocked",
                organization_id=scan.organization_id,
                resource_type="scan",
                resource_id=scan.id,
                details={"reason": err},
            )
            db.commit()
            return {"status": "failed", "reason": err}

        # Mark scan & job running.
        scan.status = "running"
        scan.current_stage = "starting"
        scan.progress_pct = 5
        scan.started_at = scan.started_at or now
        job.status = "running"
        job.worker_id = eff_worker_id
        job.attempt = attempt
        job.started_at = job.started_at or now
        job.heartbeat_at = now
        job.progress_pct = 5
        db.commit()

        # Detach values needed outside DB lock during long-running scanning.
        scan_profile = scan.profile
        scan_config = dict(scan.config or {})
        org_id = scan.organization_id
        proj_id = scan.project_id
        targ_id = scan.target_id
        max_retries = job.max_retries

    cancel_event = threading.Event()
    stop_watcher = threading.Event()

    def _poll_cancellation() -> None:
        while not stop_watcher.wait(timeout=0.5):
            if cancel_check and cancel_check(scan_id):
                cancel_event.set()
                return
            try:
                with factory() as poll_db:
                    s = poll_db.get(Scan, scan_id)
                    if s is None or s.status in ("cancelling", "cancelled") or s.cancel_requested_at is not None:
                        cancel_event.set()
                        return
            except Exception as exc:  # noqa: BLE001
                log.debug("Cancellation poll failed for scan %s: %s", scan_id, exc)
                continue

    def _update_progress(pct: int, stage: str) -> None:
        try:
            with factory() as p_db:
                s = p_db.get(Scan, scan_id)
                j = p_db.get(ScanJob, job_id)
                if s is not None and s.status == "running":
                    s.progress_pct = pct
                    s.current_stage = stage
                if j is not None and j.status == "running":
                    j.progress_pct = pct
                    j.heartbeat_at = datetime.now(UTC)
                p_db.commit()
        except Exception as exc:  # noqa: BLE001
            log.debug("Progress update failed for scan %s: %s", scan_id, exc)

    watcher = threading.Thread(target=_poll_cancellation, daemon=True)
    watcher.start()

    try:
        # Build lightweight detached ORM snapshots for the scanner function.
        detached_target = Target(
            id=targ_id,
            organization_id=org_id,
            project_id=proj_id,
            base_url=target.base_url,
            hostname=target.hostname,
            allow_subdomains=target.allow_subdomains,
            path_prefix=target.path_prefix,
            name=target.name,
            verification_token="",
        )
        detached_scan = Scan(
            id=scan_id,
            organization_id=org_id,
            project_id=proj_id,
            target_id=targ_id,
            profile=scan_profile,
            config=scan_config,
        )
        result = engine_fn(detached_target, detached_scan, policy, cancel_event, _update_progress)
    except RetryableScanError as exc:
        stop_watcher.set()
        watcher.join(timeout=2.0)
        now = datetime.now(UTC)
        with factory() as db:
            scan = db.get(Scan, scan_id)
            job = db.get(ScanJob, job_id)
            err = _sanitize_error_message(exc)
            if job is not None and attempt <= max_retries:
                job.status = "retrying"
                job.error_message = err
                job.heartbeat_at = now
                if scan is not None and scan.status not in TERMINAL_SCAN_STATUSES:
                    scan.current_stage = "retrying"
                    scan.error_message = err
                db.commit()
                raise
            if scan is not None and scan.status not in TERMINAL_SCAN_STATUSES:
                scan.status = "failed"
                scan.current_stage = "failed"
                scan.error_message = err
                scan.completed_at = now
            if job is not None:
                job.status = "failed"
                job.error_message = err
                job.finished_at = now
            db.commit()
        return {"status": "failed", "reason": err}
    except Exception as exc:  # noqa: BLE001
        stop_watcher.set()
        watcher.join(timeout=2.0)
        now = datetime.now(UTC)
        err = _sanitize_error_message(exc)
        with factory() as db:
            scan = db.get(Scan, scan_id)
            job = db.get(ScanJob, job_id)
            if scan is not None and scan.status not in TERMINAL_SCAN_STATUSES:
                if scan.status == "cancelling" or scan.cancel_requested_at is not None:
                    scan.status = "cancelled"
                    scan.current_stage = "cancelled"
                else:
                    scan.status = "failed"
                    scan.current_stage = "failed"
                    scan.error_message = err
                scan.completed_at = now
            if job is not None:
                job.status = scan.status if scan is not None else "failed"
                job.error_message = err if job.status == "failed" else ""
                job.finished_at = now
            db.commit()
        return {"status": "cancelled" if cancel_event.is_set() else "failed", "reason": err}
    finally:
        stop_watcher.set()
        watcher.join(timeout=2.0)

    # 4. Commit final scan state: never falsely report 'completed' if cancellation occurred.
    now = datetime.now(UTC)
    with factory() as db:
        scan = db.get(Scan, scan_id)
        job = db.get(ScanJob, job_id)
        if scan is None or job is None:
            return {"status": "failed", "reason": "scan_deleted_during_execution"}

        ext_cancelled = cancel_check(scan_id) if cancel_check else False
        was_cancelled = (
            cancel_event.is_set()
            or bool(result.get("cancelled"))
            or ext_cancelled
            or scan.status == "cancelling"
            or scan.cancel_requested_at is not None
        )

        scan.pages_crawled = int(result.get("pages_crawled", 0))
        scan.endpoints_discovered = int(result.get("endpoints_discovered", 0))
        scan.requests_sent = int(result.get("requests_sent", 0))

        if was_cancelled:
            scan.status = "cancelled"
            scan.current_stage = "cancelled"
            scan.completed_at = now
            job.status = "cancelled"
            job.finished_at = now
            record_audit_event(
                db,
                action="scan.cancelled",
                organization_id=scan.organization_id,
                resource_type="scan",
                resource_id=scan.id,
            )
            db.commit()
            return {"status": "cancelled"}

        scan.status = "verifying"
        scan.current_stage = "persisting_findings"
        scan.progress_pct = 90
        db.flush()

        lifecycle_stats = persist_scan_findings(
            db, scan, list(result.get("findings", [])), complete_scan=True
        )
        scan.status = "completed"
        scan.current_stage = "completed"
        scan.progress_pct = 100
        scan.completed_at = now
        job.status = "completed"
        job.progress_pct = 100
        job.finished_at = now
        job.execution_metadata = {
            "pages_crawled": scan.pages_crawled,
            "endpoints_discovered": scan.endpoints_discovered,
            "requests_sent": scan.requests_sent,
            "lifecycle_stats": lifecycle_stats,
        }
        record_audit_event(
            db,
            action="scan.completed",
            organization_id=scan.organization_id,
            resource_type="scan",
            resource_id=scan.id,
            details=lifecycle_stats,
        )
        db.commit()
        return {"status": "completed", "lifecycle_stats": lifecycle_stats}


def mark_job_timed_out(
    scan_id: str,
    job_id: str,
    *,
    session_factory: sessionmaker[Session] | None = None,
    settings: Settings | None = None,
) -> None:
    """Marks a scan/job cleanly after Celery SoftTimeLimitExceeded."""
    cfg = settings or get_settings()
    factory = session_factory or _default_worker_session_factory(cfg)
    now = datetime.now(UTC)
    with factory() as db:
        scan = db.get(Scan, scan_id)
        job = db.get(ScanJob, job_id)
        if scan is not None and scan.status not in TERMINAL_SCAN_STATUSES:
            scan.status = "failed"
            scan.current_stage = "timed_out"
            scan.error_message = "Scan exceeded maximum execution time limit."
            scan.completed_at = now
        if job is not None:
            job.status = "timed_out"
            job.error_message = "Task hit Celery soft time limit."
            job.finished_at = now
        db.commit()
