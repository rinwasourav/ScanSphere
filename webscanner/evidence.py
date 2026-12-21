"""Sanitized evidence construction, credential redaction, safe cURL PoCs,
and deterministic finding fingerprinting.
"""

from __future__ import annotations

import hashlib
import re
import shlex
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .scope import canonical_url_base

REDACTED_VALUE = "<REDACTED>"

SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "api-key",
        "apikey",
        "private-token",
        "x-access-token",
        "x-session-token",
    }
)

SENSITIVE_PARAM_NAMES = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pass",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "auth",
        "session",
        "sessionid",
        "sid",
        "jwt",
        "csrf",
        "csrf_token",
        "user_token",
    }
)


def is_sensitive_header(name: str) -> bool:
    lower = name.strip().lower()
    if lower in SENSITIVE_HEADER_NAMES:
        return True
    return any(tok in lower for tok in ("token", "secret", "api-key", "apikey", "auth"))


def is_sensitive_param(name: str) -> bool:
    lower = name.strip().lower()
    if lower in SENSITIVE_PARAM_NAMES:
        return True
    return any(tok in lower for tok in ("password", "passwd", "secret", "api_key", "apikey", "token"))


def redact_headers(headers: Mapping[str, Any] | None) -> dict[str, str]:
    """Returns a copy of headers with sensitive values replaced by ``<REDACTED>``."""
    if not headers:
        return {}
    sanitized: dict[str, str] = {}
    for key, value in headers.items():
        key_str = str(key)
        if is_sensitive_header(key_str):
            sanitized[key_str] = REDACTED_VALUE
        else:
            sanitized[key_str] = str(value)
    return sanitized


def _iter_param_pairs(data: Mapping[str, Any] | list[tuple[str, Any]] | None) -> list[tuple[str, str]]:
    if not data:
        return []
    pairs: list[tuple[str, str]] = []
    items = data.items() if isinstance(data, Mapping) else data
    for key, value in items:
        key_str = str(key)
        if isinstance(value, (list, tuple)):
            for item in value:
                pairs.append((key_str, str(item)))
        else:
            pairs.append((key_str, str(value)))
    return pairs


def redact_params(
    data: Mapping[str, Any] | list[tuple[str, Any]] | None,
    *,
    preserve_param: str | None = None,
) -> list[tuple[str, str]]:
    """Redacts sensitive parameter values unless explicitly preserved (e.g. target fuzz param)."""
    result: list[tuple[str, str]] = []
    for key, value in _iter_param_pairs(data):
        if key != preserve_param and is_sensitive_param(key):
            result.append((key, REDACTED_VALUE))
        else:
            result.append((key, value))
    return result


def redact_url_query(url: str, *, preserve_param: str | None = None) -> str:
    """Redacts sensitive query-string parameter values inside a URL."""
    parsed = urlparse(url)
    if not parsed.query:
        return url
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    redacted = [
        (k, REDACTED_VALUE if (k != preserve_param and is_sensitive_param(k)) else v)
        for k, v in pairs
    ]
    return urlunparse(parsed._replace(query=urlencode(redacted, doseq=True)))


def build_safe_curl_poc(
    url: str,
    method: str,
    data: Mapping[str, Any] | list[tuple[str, Any]] | None = None,
    *,
    headers: Mapping[str, Any] | None = None,
    has_cookies: bool = False,
    preserve_param: str | None = None,
) -> str:
    """Builds a shell-escaped, credential-redacted cURL reproduction command.

    Never emits real session cookies, Authorization tokens, API keys, or
    sensitive companion form parameters (such as passwords or CSRF tokens).
    Every dynamic token is quoted with ``shlex.quote`` so payloads containing
    quotes or shell metacharacters cannot break shell escaping.
    """
    norm_method = method.upper()
    parts = ["curl", "-i", "-sS", "-X", shlex.quote(norm_method)]

    sanitized_headers = redact_headers(headers)
    has_cookie_header = any(k.lower() == "cookie" for k in sanitized_headers)
    for k, v in sanitized_headers.items():
        parts.append("-H")
        parts.append(shlex.quote(f"{k}: {v}"))

    if has_cookies and not has_cookie_header:
        parts.append("-H")
        parts.append(shlex.quote(f"Cookie: {REDACTED_VALUE}"))

    safe_url = redact_url_query(url, preserve_param=preserve_param)
    safe_pairs = redact_params(data, preserve_param=preserve_param)

    if norm_method == "POST":
        parts.append(shlex.quote(safe_url))
        if safe_pairs:
            encoded_body = urlencode(safe_pairs)
            parts.append("--data-raw")
            parts.append(shlex.quote(encoded_body))
    else:
        if safe_pairs:
            parsed = urlparse(safe_url)
            existing = parse_qsl(parsed.query, keep_blank_values=True)
            merged = existing + safe_pairs
            full_url = urlunparse(parsed._replace(query=urlencode(merged)))
        else:
            full_url = safe_url
        parts.append(shlex.quote(full_url))

    return " ".join(parts)


def extract_response_snippet(
    text: str,
    *,
    pattern: re.Pattern[str] | None = None,
    needle: str | None = None,
    max_len: int = 240,
) -> str:
    """Extracts a bounded snippet around a matched indicator without storing full bodies."""
    if not text:
        return ""
    start_idx = 0
    end_idx = min(len(text), max_len)

    if pattern is not None:
        match = pattern.search(text)
        if match:
            start_idx = max(0, match.start() - 40)
            end_idx = min(len(text), match.end() + 80)
    elif needle:
        idx = text.find(needle)
        if idx != -1:
            start_idx = max(0, idx - 40)
            end_idx = min(len(text), idx + len(needle) + 80)

    snippet = text[start_idx:end_idx]
    snippet = re.sub(r"\s+", " ", snippet).strip()
    if len(snippet) > max_len:
        snippet = snippet[: max_len - 3] + "..."
    return snippet


def compute_finding_fingerprint(
    url: str,
    method: str,
    parameter: str,
    finding_type: str,
) -> str:
    """Deterministic SHA-256 fingerprint for deduplication and retest tracking."""
    base_url = canonical_url_base(url)
    canonical = f"{base_url}|{method.upper()}|{parameter}|{finding_type.strip().lower()}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_evidence_record(
    *,
    url: str,
    method: str,
    parameter: str,
    payload: str,
    indicator: str,
    verification_method: str,
    snippet: str = "",
    request_headers: Mapping[str, Any] | None = None,
    cookies_present: bool = False,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Constructs a structured, sanitized evidence record safe for storage and reports."""
    return {
        "url": redact_url_query(url, preserve_param=parameter),
        "method": method.upper(),
        "parameter": parameter,
        "payload": payload,
        "indicator": indicator,
        "snippet": snippet,
        "request_headers": redact_headers(request_headers),
        "cookies_present": cookies_present,
        "verification_method": verification_method,
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "details": dict(details) if details else {},
    }
