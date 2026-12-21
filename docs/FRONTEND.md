# ScanSphere Web Dashboard (`frontend/`)

The ScanSphere Web Dashboard is a Next.js (App Router) + TypeScript + Tailwind CSS application that acts as the customer-facing UI for the existing FastAPI control plane (`backend/`).

## Architecture

```
Browser (React 19, no tokens in JS/localStorage)
    │  Same-origin HttpOnly cookies (ss_access, ss_refresh)
    ▼
Next.js App Router BFF (/api/auth/*, /api/backend/[...path])
    │  Authorization: Bearer <ss_access>  (transparent refresh rotation on 401)
    ▼
FastAPI Control Plane (/api/v1/*)
    │
    ▼
PostgreSQL 16 + Redis 7 + Isolated Celery Scan Workers
```

### Key Security Properties
- **No tokens in browser storage**: Access and refresh JWTs are stored exclusively in `HttpOnly`, `SameSite=Lax` cookies (`Secure` in production or when `SCANSPHERE_COOKIE_SECURE=true`).
- **Allowlisted BFF proxy**: `frontend/lib/bff.ts` permits only `auth`, `organizations`, `projects`, `targets`, `scans`, `findings`, and `health` prefixes and rejects traversal segments (`.`, `..`, `/`, `\`, NUL).
- **Transparent token rotation**: When the FastAPI backend returns `401`, the proxy calls `/api/v1/auth/refresh` server-side, updates cookies atomically, and retries the request once. Failed refreshes clear auth cookies.
- **Server-only backend URL**: `SCANSPHERE_API_URL` is never exposed as a `NEXT_PUBLIC_*` variable.
- **No hardcoded demo data**: All dashboard metrics, charts, tables, and finding details load directly from FastAPI endpoints.
- **Honest unimplemented features**: Forgot-password/reset and MFA (TOTP) backend endpoints do not exist yet; the UI states this clearly instead of simulating success.

## Directory Layout

```
frontend/
├── app/
│   ├── (auth)/             # login, register, verify-email, forgot-password
│   ├── (app)/              # dashboard, organizations, projects, targets, scans, findings, settings
│   └── api/
│       ├── auth/           # login, register, logout, verify-email, resend-verification, me
│       └── backend/[...path]/ # authenticated BFF proxy
├── components/
│   ├── layout/             # AppShell (sidebar, topbar, org switcher, theme toggle)
│   ├── shared/             # badges, PageHeader, EmptyState, ErrorState, CopyButton
│   └── ui/                 # Button, Card, Input, Label, Badge, Alert, Table, Dialog
├── features/dashboard/     # Recharts visualizations (SeverityBarChart, ScanStatusChart)
├── hooks/                  # useAuth, useTheme
├── lib/                    # api-client, bff, cookies, utils, validators
├── services/               # typed API wrappers per domain
├── styles/tokens.css       # light (default) & dark CSS design tokens
├── types/api.ts            # TypeScript mirrors of FastAPI Pydantic schemas
└── tests/
    ├── unit/               # Vitest + Testing Library unit/component tests
    └── e2e/                # Playwright end-to-end tests
```

## Environment Variables

Copy `frontend/.env.example` to `frontend/.env.local`:

| Variable | Default | Purpose |
| --- | --- | --- |
| `SCANSPHERE_API_URL` | `http://127.0.0.1:8000` | Server-side base URL for FastAPI backend |
| `SCANSPHERE_COOKIE_SECURE` | `true` in production | Force `Secure` attribute on auth cookies (`false` only for local HTTP) |
| `PLAYWRIGHT_BASE_URL` | `http://127.0.0.1:3000` | Target URL for Playwright E2E tests |
| `E2E_EMAIL` / `E2E_PASSWORD` | unset | Optional verified test account credentials to run authenticated E2E flows |

## Local Development

```bash
# 1. Start the FastAPI backend (from repo root)
uvicorn backend.app.main:app --reload --port 8000

# 2. Install frontend dependencies and start Next.js
cd frontend
npm install --legacy-peer-deps
npm run dev
```

Open `http://127.0.0.1:3000`.

## Scripts & Verification

```bash
cd frontend
npm run lint        # ESLint (Next.js Core Web Vitals + TypeScript)
npm run typecheck   # tsc --noEmit
npm test            # Vitest unit & component tests
npm run build       # Production Next.js build
npm run test:e2e    # Playwright E2E suite (requires running app + Chromium)
npm audit --omit=dev
```

> **Note on `--legacy-peer-deps`**: `recharts@2.x` declares peer dependency compatibility up to React 18; React 19 works at runtime and builds cleanly, so `--legacy-peer-deps` is used during installation until migrating to Recharts 3.

## Production Deployment

1. Build with `npm run build` and serve via `npm run start` behind HTTPS (Nginx / Caddy / managed load balancer).
2. Set `SCANSPHERE_API_URL` to the internal FastAPI service URL and keep `SCANSPHERE_COOKIE_SECURE=true`.
3. Ensure `SCANSPHERE_CORS_ORIGINS` and trusted proxy headers are configured on FastAPI if applicable.
4. Keep backend credentials, database URLs, and JWT signing keys strictly on the backend — never pass them to the Next.js container.

## Current Phase 3 Limitations

- **Password reset & MFA (TOTP)**: Pending backend `/api/v1/auth/forgot-password`, `/reset-password`, and `/mfa/*` endpoints.
- **Reports (PDF/HTML/CSV exports)**: Scheduled for a subsequent phase.
- **Live scan updates**: Uses 5-second HTTP polling while scans are active rather than WebSockets/SSE.
- **Billing & subscriptions**: Explicitly excluded from Phase 3.
