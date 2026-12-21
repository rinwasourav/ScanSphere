"""Verification helpers: multi-sample timing baselines, paired control checks,
confidence scoring, and safe scan profiles.
"""

from __future__ import annotations

import statistics
import time
from collections.abc import Callable

import requests

SCAN_PROFILES = ("passive", "low_impact", "intensive")
CONFIDENCE_LEVELS = ("high", "medium", "low")
VERIFICATION_STATUSES = (
    "potential",
    "needs_verification",
    "confirmed",
    "false_positive",
    "not_reproducible",
    "accepted_risk",
    "fixed",
    "reopened",
)


def measure_baseline_latency(
    send_fn: Callable[[], requests.Response],
    *,
    samples: int = 3,
) -> dict[str, object]:
    """Collects multiple baseline response timings to reduce latency noise.

    Raises ``requests.RequestException`` if no baseline sample succeeds.
    """
    timings: list[float] = []
    last_exc: Exception | None = None
    for _ in range(max(1, samples)):
        start = time.monotonic()
        try:
            send_fn()
            timings.append(time.monotonic() - start)
        except requests.RequestException as exc:
            last_exc = exc

    if not timings:
        if last_exc is not None:
            raise last_exc
        raise requests.RequestException("Unable to measure baseline latency.")

    med = statistics.median(timings)
    min_t = min(timings)
    max_t = max(timings)
    return {
        "samples": timings,
        "median": med,
        "min": min_t,
        "max": max_t,
        "spread": max_t - min_t,
    }


def _time_single_call(fn: Callable[[float], requests.Response], timeout: float) -> tuple[float, bool]:
    """Returns ``(elapsed_seconds, timed_out)``."""
    start = time.monotonic()
    try:
        fn(timeout)
        return time.monotonic() - start, False
    except requests.exceptions.Timeout:
        return timeout, True


def verify_time_based_delay(
    send_payload_fn: Callable[[float], requests.Response],
    send_control_fn: Callable[[float], requests.Response],
    baseline: dict[str, object],
    sleep_seconds: float,
    *,
    confirm: bool = True,
) -> dict[str, object]:
    """Verifies a suspected time-based injection with control & repeat probes.

    Flow:
    1. Send the sleep payload once; compare against baseline median + adaptive threshold.
    2. If delayed and ``confirm=True``:
       a. Send a benign control request — if the control is ALSO slow, treat as
          transient latency / rate limiting and reject.
       b. Repeat the sleep payload — if delayed again, mark ``confirmed`` / ``high``;
          otherwise mark ``needs_verification`` / ``low`` rather than falsely
          presenting an unconfirmed spike as confirmed critical.
    """
    median_base = float(baseline["median"])  # type: ignore[arg-type]
    spread = float(baseline["spread"])  # type: ignore[arg-type]
    threshold = max(sleep_seconds - 1.0, spread * 3.0 + 1.0)
    timeout = median_base + sleep_seconds + 3.0

    initial_elapsed, initial_timeout = _time_single_call(send_payload_fn, timeout)
    initial_delta = initial_elapsed - median_base

    if initial_delta < threshold:
        return {
            "detected": False,
            "confidence": "low",
            "verification_status": "not_reproducible",
            "initial_delta": round(initial_delta, 3),
            "threshold": round(threshold, 3),
            "initial_timeout": initial_timeout,
        }

    if not confirm:
        return {
            "detected": True,
            "confidence": "low",
            "verification_status": "needs_verification",
            "initial_delta": round(initial_delta, 3),
            "threshold": round(threshold, 3),
            "baseline_median": round(median_base, 3),
            "baseline_spread": round(spread, 3),
            "initial_timeout": initial_timeout,
        }

    # Control probe: rule out general server slowdown or network congestion.
    control_elapsed, control_timeout = _time_single_call(send_control_fn, timeout)
    control_delta = control_elapsed - median_base
    if control_timeout or control_delta >= sleep_seconds * 0.5:
        return {
            "detected": False,
            "confidence": "low",
            "verification_status": "not_reproducible",
            "reason": "control_request_also_delayed",
            "initial_delta": round(initial_delta, 3),
            "control_delta": round(control_delta, 3),
            "threshold": round(threshold, 3),
        }

    # Confirmation probe: require repeatable sleep-induced delay.
    confirm_elapsed, confirm_timeout = _time_single_call(send_payload_fn, timeout)
    confirm_delta = confirm_elapsed - median_base
    if confirm_delta >= threshold:
        return {
            "detected": True,
            "confidence": "high",
            "verification_status": "confirmed",
            "initial_delta": round(initial_delta, 3),
            "confirm_delta": round(confirm_delta, 3),
            "control_delta": round(control_delta, 3),
            "baseline_median": round(median_base, 3),
            "baseline_spread": round(spread, 3),
            "threshold": round(threshold, 3),
            "initial_timeout": initial_timeout,
            "confirm_timeout": confirm_timeout,
        }

    return {
        "detected": True,
        "confidence": "low",
        "verification_status": "needs_verification",
        "reason": "repeat_probe_not_delayed",
        "initial_delta": round(initial_delta, 3),
        "confirm_delta": round(confirm_delta, 3),
        "control_delta": round(control_delta, 3),
        "baseline_median": round(median_base, 3),
        "baseline_spread": round(spread, 3),
        "threshold": round(threshold, 3),
    }
