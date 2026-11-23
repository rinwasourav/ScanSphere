"""Safeguards for workflows that can change application state."""

from urllib.parse import urlsplit

SENSITIVE_PATH_MARKERS = {
    "logout",
    "signout",
    "logoff",
    "purchase",
    "checkout",
    "payment",
    "transaction",
    "transfer",
    "delete",
    "unsubscribe",
    "cancel",
    "reset",
    "confirm",
}


def is_sensitive_workflow(url: str) -> bool:
    """Return whether a path commonly triggers a sensitive state change."""
    path = urlsplit(url).path.lower()
    return any(marker in path for marker in SENSITIVE_PATH_MARKERS)
