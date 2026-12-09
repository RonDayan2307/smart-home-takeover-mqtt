"""In-memory record of administrative changes made through the dashboard.

Every change is also logged to stderr. The record is lost when the server restarts, and it
only covers changes made through this dashboard instance. Never put secrets in an entry.
"""

import logging
import time
from collections import deque
from dataclasses import asdict, dataclass

logger = logging.getLogger("dashboard.audit")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s AUDIT %(message)s"))
    logger.addHandler(_handler)
logger.setLevel(logging.INFO)
logger.propagate = False


@dataclass
class AuditEntry:
    ts: float
    user: str
    action: str
    target: str


_entries: deque[AuditEntry] = deque(maxlen=200)


def record(user: str, action: str, target: str) -> None:
    _entries.append(AuditEntry(ts=time.time(), user=user, action=action, target=target))
    # %r so names containing newlines or control characters cannot forge log lines
    logger.info("user=%r action=%s target=%r", user, action, target)


def recent() -> list[dict]:
    """Newest first."""
    return [asdict(e) for e in reversed(_entries)]


def clear() -> None:
    _entries.clear()