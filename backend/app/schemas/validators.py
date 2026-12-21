"""Shared Pydantic input validation helpers."""

from __future__ import annotations


def reject_control_chars(value: str, field_name: str = "field") -> str:
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"{field_name} must not contain control characters.")
    return value


def strip_non_empty(value: str, *, min_len: int = 2, field_name: str = "field") -> str:
    reject_control_chars(value, field_name)
    cleaned = value.strip()
    if len(cleaned) < min_len:
        raise ValueError(f"{field_name} must contain at least {min_len} non-whitespace characters.")
    return cleaned
