# PostgreSQL Integration Verification (Phase 1.2)

This guide documents how to verify ScanSphere's Alembic migrations, composite
foreign-key constraints, tenant isolation, concurrent refresh-token rotation,
and token revocation against a real PostgreSQL 16 database.

## 1. Local verification via Docker Compose

```bash
docker compose -f docker-compose.test.yml up -d --wait

export SCANSPHERE_TEST_DATABASE_URL="postgresql+psycopg://scansphere:scansphere_test@localhost:5433/scansphere_test"
export SCANSPHERE_REQUIRE_POSTGRES=1

# Run full Alembic lifecycle from backend/
(cd backend && SCANSPHERE_DATABASE_URL="$SCANSPHERE_TEST_DATABASE_URL" alembic upgrade head)
(cd backend && SCANSPHERE_DATABASE_URL="$SCANSPHERE_TEST_DATABASE_URL" alembic downgrade base)
(cd backend && SCANSPHERE_DATABASE_URL="$SCANSPHERE_TEST_DATABASE_URL" alembic upgrade head)

# Run PostgreSQL integration tests
pytest -v tests/test_postgres_integration.py

# Tear down test database
docker compose -f docker-compose.test.yml down -v
```

## 2. Automated CI verification (GitHub Actions)

The `postgres-integration` job in `.github/workflows/ci.yml` runs on every push
and pull request against a live `postgres:16-alpine` service container with
`SCANSPHERE_REQUIRE_POSTGRES=1`, so missing database configuration or failures
block the workflow instead of silently skipping.

## 3. What is verified

1. `alembic upgrade 0001_initial_schema` → seed existing rows → `alembic upgrade head` (`0002_phase1_1_hardening`) preserves all existing rows and sets `users.token_version = 0`.
2. Composite foreign keys (`fk_targets_project_org_consistency`, `fk_authorizations_target_org_consistency`) reject cross-organization mismatches with `IntegrityError`.
3. `alembic downgrade base` → `alembic upgrade head` completes cleanly on PostgreSQL.
4. Six concurrent `/api/v1/auth/refresh` requests across independent SQLAlchemy sessions yield **exactly 1 winner (`200`)** and **5 rejections (`401`)**, and replay detection revokes the entire token family (including the winner's new refresh token).
5. Five concurrent `/api/v1/auth/verify-email` requests consume the token **exactly once (`200`)**.
6. Cross-organization API access returns `404`, and `/api/v1/auth/logout` immediately revokes the Bearer access token (`401`).

## 4. Current local environment status

- On the Mac used to prepare branch `phase-1.2-postgres-verification`, neither
  PostgreSQL (`psql`/`postgres`/`initdb`) nor Docker was installed, so **live
  PostgreSQL execution has NOT yet been run locally**.
- All SQLite-backed Phase 0, Phase 1, and Phase 1.1 tests, Ruff lint checks,
  and `pip-audit` were executed locally. Live PostgreSQL verification must be
  confirmed via Docker Compose or the GitHub Actions `postgres-integration` job
  after pushing the branch.
