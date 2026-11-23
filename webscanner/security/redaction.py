"""Redaction helpers for scanner output and exported reports."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_SECRET_PATTERNS = (
    re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[^\s,'\"]+"),
    re.compile(r"(?i)(cookie\s*:\s*)[^\r\n<]+"),
    re.compile(
        r"(?i)(\b(?:password|passwd|token|secret|api[_-]?key|session(?:id)?|csrf(?:token)?|sid|jwt|refresh[_-]?token|access[_-]?token)\b\s*[=:]\s*)[^&;\s,'\"]+"
    ),
)


def redact_text(value: str) -> str:
    """Replace common credential and session-token values in free text."""
    for pattern in _SECRET_PATTERNS:
        value = pattern.sub(r"\1[REDACTED]", value)
    return value


def redact_value(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if isinstance(item, str) and key.lower() in {"url", "target", "endpoint"}:
                result[key] = redact_url(item)
            else:
                result[key] = redact_value(item)
        return result
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    return value


def redact_url(value: str) -> str:
    """Strip URL credentials and replace every query value with a marker."""
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            return redact_text(value)
        hostname = parts.hostname
        if ":" in hostname:
            hostname = f"[{hostname}]"
        netloc = hostname + (f":{parts.port}" if parts.port else "")
        query = urlencode(
            [
                (key, "[REDACTED]")
                for key, _ in parse_qsl(parts.query, keep_blank_values=True)
            ]
        )
        return urlunsplit((parts.scheme, netloc, parts.path, query, ""))
    except ValueError:
        return "[REDACTED URL]"
