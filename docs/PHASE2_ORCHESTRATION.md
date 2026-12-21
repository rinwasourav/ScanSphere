# Phase 2: Scan Orchestration & Finding Management

## Architecture Overview

- **Control Plane (`backend/app/api/v1/scans.py`, `findings.py`)**: Authenticates users, enforces email verification, organization-level isolation, RBAC, target ownership + written authorization checks, server-side safety caps, idempotency keys, and one-active-scan-per-target constraints.
- **Database Schema (`backend/alembic/versions/0003_phase2_scans_findings.py`)**: Adds `scans`, `scan_jobs`, `findings`, and `evidence` with composite tenant-integrity foreign keys (`(project_id, organization_id)`, `(target_id, organization_id)`, `(scan_id, organization_id)`, `(finding_id, organization_id)`), deterministic deduplication (`uq_findings_target_fingerprint`), and a partial unique active-scan index (`uq_scans_one_active_per_target`).
- **Background Queue (`backend/app/workers/`)**: Celery 5 + Redis 7 using JSON-only serialization (`task_acks_late=True`, `worker_prefetch_multiplier=1`, bounded retries and soft/hard timeouts).
- **Isolated Worker Execution (`backend/app/workers/runner.py`, `infrastructure/docker/Dockerfile.worker`, `docker-compose.worker.yml`)**:
  - Revalidates ownership verification, active written authorization, `ScopePolicy`, and DNS resolution **immediately before scanning**.
  - Runs as non-root UID/GID `10001`, read-only filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, CPU/memory/PID limits, no Docker socket, and supports a dedicated least-privilege `SCANSPHERE_WORKER_DATABASE_URL`.
  - Polls cancellation state in both the database and Redis; running scans transition `cancelling` → `cancelled` only after the worker confirms stop.
- **Findings & Evidence (`backend/app/services/findings.py`)**:
  - Deduplicates per target via deterministic SHA-256 fingerprints.
  - Lifecycle statuses: `new`, `existing`, `fixed`, `reopened`, `accepted_risk`.
  - Passive scans never falsely close active vulnerability types (`SQLi`, `XSS`, `CMDi`, `LFI`, `Open Redirect`).
  - Redacts cookies, bearer tokens, passwords, and API keys before persistence.

## API Endpoints

| Method | Path | Role | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/v1/scans` | Analyst / Admin | Create authorized scan (supports `Idempotency-Key`) |
| `GET` | `/api/v1/scans` | All verified members | List org-scoped scans |
| `GET` | `/api/v1/scans/{scan_id}` | All verified members | Scan status, progress, metrics |
| `POST` | `/api/v1/scans/{scan_id}/cancel` | Analyst / Admin | Cancel queued (`200 cancelled`) or running (`202 cancelling`) scan |
| `GET` | `/api/v1/scans/{scan_id}/jobs` | All verified members | Job execution & retry history |
| `GET` | `/api/v1/scans/{scan_id}/findings` | All verified members | Findings observed in a specific scan |
| `GET` | `/api/v1/findings` | All verified members | List & filter org-scoped findings |
| `GET` | `/api/v1/findings/{finding_id}` | All verified members | Finding details + sanitized evidence |
| `PATCH` | `/api/v1/findings/{finding_id}` | Analyst / Admin | Update lifecycle / verification status |

## Current Local Verification Limitations

- Live PostgreSQL 16 and Redis 7 containers are **not** installed locally on this Mac, so `test_postgres_integration.py` and `test_redis_integration.py` skip locally and execute against real `postgres:16-alpine` and `redis:7-alpine` service containers in GitHub Actions (`SCANSPHERE_REQUIRE_POSTGRES=1`, `SCANSPHERE_REQUIRE_REDIS=1`).
- Celery worker container (`infrastructure/docker/Dockerfile.worker`) is provided and reviewed statically; building/running it requires Docker.
