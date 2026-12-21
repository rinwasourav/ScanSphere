"""Email delivery abstraction so verification/reset emails are pluggable."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Protocol

log = logging.getLogger("scansphere.email")


@dataclass(frozen=True)
class EmailMessage:
    to: str
    subject: str
    text_body: str
    html_body: str = ""
    # Metadata strictly for in-memory testing/debugging; never logged.
    metadata: dict[str, str] = field(default_factory=dict)


class EmailSender(Protocol):
    def send(self, message: EmailMessage) -> None: ...


class LoggingEmailSender:
    """Default safe email sender that logs metadata WITHOUT secret tokens or links."""

    def send(self, message: EmailMessage) -> None:
        log.info("Queued email to=%s subject=%s", message.to, message.subject)


class InMemoryEmailSender:
    """Test/dev email sender capturing outgoing messages in memory."""

    def __init__(self) -> None:
        self.sent: list[EmailMessage] = []

    def send(self, message: EmailMessage) -> None:
        self.sent.append(message)

    def clear(self) -> None:
        self.sent.clear()


_default_sender: EmailSender = LoggingEmailSender()


def get_email_sender() -> EmailSender:
    return _default_sender
