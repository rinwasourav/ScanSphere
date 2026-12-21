"""Domain ownership verification (DNS TXT & HTTP file) and scan eligibility gate."""

from __future__ import annotations

import hmac
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin

import dns.exception
import dns.resolver
import requests
from sqlalchemy import select
from sqlalchemy.orm import Session

from webscanner.scope import ScopePolicy, ScopeViolationError
from webscanner.transport import SafeHTTPClient

from ..models.project import AuthorizationRecord, Target

CHALLENGE_DNS_PREFIX = "_scansphere-verify"
CHALLENGE_HTTP_PATH = "/.well-known/scansphere-verify.txt"
MAX_HTTP_CHALLENGE_BYTES = 4096

TxtResolverFunc = Callable[[str], list[str]]


@dataclass(frozen=True)
class VerificationResult:
    verified: bool
    method: str
    detail: str


def default_txt_resolver(record_name: str) -> list[str]:
    """Queries DNS TXT records with strict timeouts."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 3.0
    answers = resolver.resolve(record_name, "TXT")
    records: list[str] = []
    for rdata in answers:
        # Join multi-chunk TXT strings cleanly without surrounding quotes.
        chunks = [
            part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
            for part in getattr(rdata, "strings", ())
        ]
        value = "".join(chunks) if chunks else str(rdata).strip('"')
        records.append(value.strip())
    return records


def verify_dns_txt(
    hostname: str,
    expected_token: str,
    *,
    txt_resolver: TxtResolverFunc | None = None,
) -> VerificationResult:
    """Checks for an exact matching DNS TXT challenge record."""
    record_name = f"{CHALLENGE_DNS_PREFIX}.{hostname}"
    lookup = txt_resolver or default_txt_resolver
    try:
        records = lookup(record_name)
    except (dns.exception.DNSException, OSError):
        return VerificationResult(
            verified=False,
            method="dns_txt",
            detail=f"Could not resolve TXT record '{record_name}'.",
        )

    for value in records:
        if hmac.compare_digest(value.strip(), expected_token):
            return VerificationResult(
                verified=True,
                method="dns_txt",
                detail=f"Verified TXT record '{record_name}'.",
            )

    return VerificationResult(
        verified=False,
        method="dns_txt",
        detail=f"Expected token was not found in TXT records for '{record_name}'.",
    )


def verify_http_file(
    base_url: str,
    expected_token: str,
    *,
    scope_policy: ScopePolicy,
    http_client: SafeHTTPClient | None = None,
) -> VerificationResult:
    """Fetches ``/.well-known/scansphere-verify.txt`` via hardened SafeHTTPClient."""
    challenge_url = urljoin(base_url.rstrip("/") + "/", CHALLENGE_HTTP_PATH.lstrip("/"))
    try:
        scope_policy.validate_url(challenge_url, resolve_dns=True)
    except ScopeViolationError as exc:
        return VerificationResult(
            verified=False,
            method="http_file",
            detail=f"Challenge URL blocked by scope policy: {exc}",
        )

    session = requests.Session()
    session.trust_env = False
    client = http_client or SafeHTTPClient(
        session,
        scope_policy,
        max_retries=1,
        max_redirects=2,
        default_timeout=5.0,
    )
    try:
        res = client.get(challenge_url, timeout=5.0, allow_redirects=False, handle_reauth=False)
    except (requests.RequestException, ScopeViolationError):
        return VerificationResult(
            verified=False,
            method="http_file",
            detail=f"Could not fetch HTTP challenge file at '{CHALLENGE_HTTP_PATH}'.",
        )

    if res.status_code != 200:
        return VerificationResult(
            verified=False,
            method="http_file",
            detail=f"HTTP challenge returned status {res.status_code}; expected 200.",
        )

    raw_bytes = res.content or b""
    if len(raw_bytes) > MAX_HTTP_CHALLENGE_BYTES:
        return VerificationResult(
            verified=False,
            method="http_file",
            detail="HTTP challenge response exceeded maximum allowed size.",
        )

    candidate = raw_bytes.decode("utf-8", errors="ignore").strip()
    if hmac.compare_digest(candidate, expected_token):
        return VerificationResult(
            verified=True,
            method="http_file",
            detail=f"Verified HTTP challenge file at '{CHALLENGE_HTTP_PATH}'.",
        )

    return VerificationResult(
        verified=False,
        method="http_file",
        detail="HTTP challenge file content did not match expected token.",
    )


def evaluate_scan_eligibility(
    db: Session,
    target: Target,
    *,
    now: datetime | None = None,
) -> tuple[bool, bool, bool, list[str]]:
    """Checks both ownership verification AND active written authorization.

    Returns ``(eligible, ownership_verified, has_active_authorization, reasons)``.
    """
    current_time = now or datetime.now(timezone.utc)
    reasons: list[str] = []

    ownership_verified = (
        target.verification_status == "verified" and target.verified_at is not None
    )
    if not ownership_verified:
        reasons.append("Target domain ownership has not been verified.")

    auth_rows = db.scalars(
        select(AuthorizationRecord).where(
            AuthorizationRecord.target_id == target.id,
            AuthorizationRecord.organization_id == target.organization_id,
            AuthorizationRecord.revoked_at.is_(None),
            AuthorizationRecord.attested_permission.is_(True),
        )
    ).all()

    has_active_auth = False
    for record in auth_rows:
        exp = (
            record.expires_at
            if record.expires_at.tzinfo is not None
            else record.expires_at.replace(tzinfo=timezone.utc)
        )
        if exp > current_time:
            has_active_auth = True
            break

    if not has_active_auth:
        reasons.append("No active, non-expired written authorization record exists for this target.")

    return (ownership_verified and has_active_auth), ownership_verified, has_active_auth, reasons


def get_target_verifier():
    """Injectable verifier hook (allows clean dependency overrides in tests)."""
    return {
        "dns_txt": verify_dns_txt,
        "http_file": verify_http_file,
    }
