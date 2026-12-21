"""Finding persistence, fingerprint deduplication, lifecycle tracking, and evidence redaction."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from webscanner.evidence import (
    REDACTED_VALUE,
    compute_finding_fingerprint,
    redact_headers,
    redact_url_query,
)

from ..models.scan import Evidence, Finding, Scan
from .audit import _sanitize_details

_COOKIE_HEADER_RE = re.compile(r"(Cookie\s*:\s*)(?!<REDACTED>)[^\r\n'\"]+", re.IGNORECASE)
_BEARER_RE = re.compile(r"(Bearer\s+)(?!<REDACTED>)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_PASSWORD_KV_RE = re.compile(r"(password\s*=\s*)(?!<REDACTED>)[^&\s'\"]+", re.IGNORECASE)
_MAX_SNIPPET_LEN = 512

# Categories detectable only by active scanning profiles.
_PASSIVE_ONLY_VULN_TYPES = frozenset(
    {
        "Missing HttpOnly Cookie Flag",
        "Missing Secure Cookie Flag",
    }
)


def _is_passive_finding(vuln_type: str) -> bool:
    return vuln_type in _PASSIVE_ONLY_VULN_TYPES or vuln_type.startswith(
        "Missing Security Header:"
    )


def sanitize_text_secret_leak(value: str) -> str:
    """Defense-in-depth scrubbing of cookie/bearer/password strings from PoCs & snippets."""
    cleaned = _COOKIE_HEADER_RE.sub(rf"\1{REDACTED_VALUE}", value or "")
    cleaned = _BEARER_RE.sub(rf"\1{REDACTED_VALUE}", cleaned)
    cleaned = _PASSWORD_KV_RE.sub(rf"\1{REDACTED_VALUE}", cleaned)
    return cleaned


def sanitize_evidence_metadata(raw_evidence: dict[str, Any] | None) -> dict[str, Any]:
    """Produces strictly redacted request metadata safe to persist in PostgreSQL."""
    if not raw_evidence:
        return {}
    meta: dict[str, Any] = {
        "method": str(raw_evidence.get("method", "")).upper(),
        "parameter": str(raw_evidence.get("parameter", "")),
        "cookies_present": bool(raw_evidence.get("cookies_present", False)),
        "timestamp_utc": str(raw_evidence.get("timestamp_utc", "")),
    }
    raw_url = str(raw_evidence.get("url", ""))
    if raw_url:
        meta["url"] = redact_url_query(raw_url, preserve_param=meta["parameter"] or None)
    headers = raw_evidence.get("request_headers")
    if isinstance(headers, dict):
        meta["request_headers"] = redact_headers(headers)
    details = raw_evidence.get("details")
    if isinstance(details, dict) and details:
        meta["details"] = _sanitize_details(details)
    return _sanitize_details(meta)


def _classify_evidence_type(verification_method: str) -> str:
    lower = (verification_method or "").lower()
    if "time" in lower:
        return "timing_verification"
    if "cookie" in lower:
        return "passive_cookie"
    if "header" in lower:
        return "passive_header"
    if "redirect" in lower:
        return "redirect_proof"
    if "dialog" in lower:
        return "dom_proof"
    return "http_proof"


def persist_scan_findings(
    db: Session,
    scan: Scan,
    raw_findings: list[dict[str, Any]],
    *,
    complete_scan: bool = True,
) -> dict[str, int]:
    """Persists deduplicated findings & sanitized evidence and updates lifecycle statuses.

    Lifecycle rules:
    - Never seen before on target -> ``new``
    - Seen before and ``accepted_risk`` -> remains ``accepted_risk`` (preserves human triage)
    - Seen before and ``fixed`` -> transitions to ``reopened`` (clears ``resolved_at``)
    - Seen before and ``new``/``existing``/``reopened`` -> transitions to ``existing``
    - Absent from a **completed** scan with compatible profile -> transitions to ``fixed``
    """
    now = datetime.now(UTC)
    stats = {"new": 0, "existing": 0, "reopened": 0, "fixed": 0, "accepted_risk": 0}

    # Deduplicate raw findings within this scan run by deterministic fingerprint.
    by_fingerprint: dict[str, dict[str, Any]] = {}
    for raw in raw_findings:
        url = str(raw.get("url", ""))
        method = str(raw.get("method", "GET")).upper()
        parameter = str(raw.get("parameter", ""))
        title = str(raw.get("title", "Unknown Finding"))
        fp = str(raw.get("fingerprint") or compute_finding_fingerprint(url, method, parameter, title))
        if fp not in by_fingerprint:
            by_fingerprint[fp] = raw

    existing_rows = db.scalars(
        select(Finding).where(
            Finding.target_id == scan.target_id,
            Finding.organization_id == scan.organization_id,
        )
    ).all()
    existing_by_fp = {row.fingerprint: row for row in existing_rows}

    for fp, raw in by_fingerprint.items():
        url = redact_url_query(
            str(raw.get("url", "")), preserve_param=str(raw.get("parameter", "")) or None
        )
        method = str(raw.get("method", "GET")).upper()
        parameter = str(raw.get("parameter", ""))
        title = str(raw.get("title", "Unknown Finding"))
        vuln_type = str(raw.get("vulnerability_type") or title)
        severity = str(raw.get("severity", "INFO")).upper()
        confidence = str(raw.get("confidence", "low")).lower()
        verification_status = str(raw.get("verification_status", "potential")).lower()
        cvss_score = raw.get("cvss_score")
        cvss_vector = str(raw.get("cvss_vector", "N/A"))
        cvss_source = str(raw.get("cvss_source", "representative"))
        description = sanitize_text_secret_leak(str(raw.get("description", "")))
        remediation = str(raw.get("remediation", ""))
        curl_poc = sanitize_text_secret_leak(str(raw.get("curl_poc", "")))

        finding = existing_by_fp.get(fp)
        if finding is None:
            finding = Finding(
                organization_id=scan.organization_id,
                project_id=scan.project_id,
                target_id=scan.target_id,
                first_scan_id=scan.id,
                last_scan_id=scan.id,
                fingerprint=fp,
                vulnerability_type=vuln_type,
                title=title,
                endpoint=url,
                http_method=method,
                parameter=parameter,
                severity=severity,
                confidence=confidence,
                verification_status=verification_status,
                lifecycle_status="new",
                cvss_score=float(cvss_score) if isinstance(cvss_score, (int, float)) else None,
                cvss_vector=cvss_vector,
                cvss_source=cvss_source,
                description=description,
                remediation=remediation,
                curl_poc=curl_poc,
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(finding)
            db.flush()
            stats["new"] += 1
        else:
            finding.last_scan_id = scan.id
            finding.last_seen_at = now
            finding.severity = severity
            finding.confidence = confidence
            finding.verification_status = verification_status
            finding.description = description
            finding.remediation = remediation
            finding.curl_poc = curl_poc

            if finding.lifecycle_status == "accepted_risk":
                stats["accepted_risk"] += 1
            elif finding.lifecycle_status == "fixed":
                finding.lifecycle_status = "reopened"
                finding.resolved_at = None
                stats["reopened"] += 1
            else:
                finding.lifecycle_status = "existing"
                stats["existing"] += 1

        raw_ev = raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {}
        verification_method = str(raw_ev.get("verification_method", ""))
        snippet = sanitize_text_secret_leak(str(raw_ev.get("snippet", "")))[:_MAX_SNIPPET_LEN]
        indicator = sanitize_text_secret_leak(str(raw_ev.get("indicator", title)))[:512]
        db.add(
            Evidence(
                organization_id=scan.organization_id,
                finding_id=finding.id,
                scan_id=scan.id,
                evidence_type=_classify_evidence_type(verification_method),
                indicator=indicator,
                snippet=snippet,
                request_metadata=sanitize_evidence_metadata(raw_ev),
                verification_method=verification_method,
                captured_at=now,
            )
        )

    # Mark previously open findings as fixed ONLY after a successfully completed scan
    # with compatible check coverage (a passive scan must never close active SQLi/XSS).
    if complete_scan:
        seen_fps = set(by_fingerprint.keys())
        for fp, finding in existing_by_fp.items():
            if fp in seen_fps:
                continue
            if finding.lifecycle_status not in ("new", "existing", "reopened"):
                continue
            if scan.profile == "passive" and not _is_passive_finding(finding.vulnerability_type):
                continue
            finding.lifecycle_status = "fixed"
            finding.resolved_at = now
            stats["fixed"] += 1

    return stats
