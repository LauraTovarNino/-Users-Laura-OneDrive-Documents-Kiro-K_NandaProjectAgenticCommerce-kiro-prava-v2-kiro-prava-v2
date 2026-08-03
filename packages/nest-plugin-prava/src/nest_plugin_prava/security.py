"""
security.py — Security infrastructure: SecretManager, ScrubFilter, AuditLogger,
              CircuitBreaker.

PCI DSS v4.0.1 REQ-3, 6, 7, 8, 10 controls live here.
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import ClassVar

from pydantic import SecretStr


# ---------------------------------------------------------------------------
# SecretManager — REQ-7, REQ-8
# ---------------------------------------------------------------------------

class SecretManager:
    """Single point of access for the Prava API key.

    Wraps SecretStr to prevent accidental str() or repr() exposure.
    Warns when get_auth_header() is called more than once per request lifecycle
    (indicates a potential key leakage pattern).
    """

    def __init__(self, raw_key: str) -> None:
        if not raw_key or len(raw_key) < 16:
            raise ValueError("PRAVA_API_KEY appears invalid (too short or empty)")
        self._secret: SecretStr = SecretStr(raw_key)
        self._access_count: int = 0
        self._log = logging.getLogger("prava.security")

    def get_auth_header(self) -> str:
        """Return 'Bearer <key>'. Call exactly once per HTTP request."""
        self._access_count += 1
        if self._access_count > 1:
            self._log.warning(
                "SecretManager accessed %d times in one request — check for key leakage",
                self._access_count,
            )
        return f"Bearer {self._secret.get_secret_value()}"

    def reset_access_count(self) -> None:
        """Call at the end of each request lifecycle."""
        self._access_count = 0


# ---------------------------------------------------------------------------
# ScrubFilter — REQ-3, REQ-10
# ---------------------------------------------------------------------------

class ScrubFilter(logging.Filter):
    """Attaches to all log handlers. Scrubs sensitive patterns before write.

    Patterns covered:
    - Prava payment IDs:     pay_xxx  → pay_[REDACTED]
    - Visa token refs:       tok_xxx  → tok_[REDACTED]
    - Refund IDs:            ref_xxx  → ref_[REDACTED]
    - Quote IDs:             q_xxx    → q_[REDACTED]
    - Potential PANs:        13-19 digit sequences → [PAN-REDACTED]
    - Bearer tokens:         Bearer xxx → Bearer [KEY-REDACTED]
    - CVV JSON fields:       "cvv": "xxx" → "cvv": "[REDACTED]"
    - Card number fields:    "card_number": "xxx" → "card_number": "[REDACTED]"
    """

    PATTERNS: ClassVar[list[tuple[re.Pattern[str], str]]] = [
        (re.compile(r'pay_[a-zA-Z0-9]{8,}'), 'pay_[REDACTED]'),
        (re.compile(r'tok_[a-zA-Z0-9]{8,}'), 'tok_[REDACTED]'),
        (re.compile(r'ref_[a-zA-Z0-9]{8,}'), 'ref_[REDACTED]'),
        (re.compile(r'q_[a-zA-Z0-9]{8,}'), 'q_[REDACTED]'),
        (re.compile(r'\b\d{13,19}\b'), '[PAN-REDACTED]'),
        (re.compile(r'Bearer [a-zA-Z0-9\-_\.]{8,}'), 'Bearer [KEY-REDACTED]'),
        (re.compile(r'"cvv"\s*:\s*"\d{3,4}"'), '"cvv": "[REDACTED]"'),
        (re.compile(r'"card_number"\s*:\s*"[\d\s\-]+"'), '"card_number": "[REDACTED]"'),
    ]

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self._scrub(str(record.msg))
        if record.args:
            record.args = tuple(
                self._scrub(str(a)) if isinstance(a, str) else a
                for a in (record.args if isinstance(record.args, tuple) else (record.args,))
            )
        return True

    def _scrub(self, text: str) -> str:
        for pattern, replacement in self.PATTERNS:
            text = pattern.sub(replacement, text)
        return text


# ---------------------------------------------------------------------------
# AuditLogger — REQ-10
# ---------------------------------------------------------------------------

class AuditLogger:
    """Writes structured JSONL audit events. Zero CHD in any field.

    All payment IDs are truncated to first 8 chars before logging.
    ScrubFilter is attached to the underlying handler for defence-in-depth.
    """

    def __init__(self) -> None:
        self._log = logging.getLogger("prava.audit")
        # Attach scrub filter to every handler on the audit logger
        scrub = ScrubFilter()
        for handler in logging.root.handlers:
            handler.addFilter(scrub)

    def _emit(self, op: str, **fields: object) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "op": op,
            **{k: v for k, v in fields.items() if v is not None},
        }
        self._log.info(json.dumps(entry))

    def quote_requested(self, buyer: str, seller: str, amount: float, currency: str) -> None:
        self._emit("quote_requested", buyer=buyer, seller=seller, amount=amount, currency=currency)

    def quote_received(self, quote_id_prefix: str, expires_at: str) -> None:
        self._emit("quote_received", pid=quote_id_prefix, expires_at=expires_at)

    def trust_check_failed(self, seller: str, score: float) -> None:
        self._emit("trust_check_failed", seller=seller, score=score)

    def trust_check_passed(self, seller: str, score: float) -> None:
        self._emit("trust_check_passed", seller=seller, score=score)

    def goal_hijack_detected(self, expected: str, actual: str) -> None:
        self._emit("goal_hijack_detected", expected=expected[:8], actual=actual[:8])

    def price_manipulation_detected(self, quoted: float, charged: float) -> None:
        self._emit("price_manipulation_detected", quoted=quoted, charged=charged)

    def pay_initiated(self, buyer: str, seller: str, amount: float, currency: str) -> None:
        self._emit("pay_initiated", buyer=buyer, seller=seller, amount=amount, currency=currency)

    def pay_result(self, pid_prefix: str, status: str) -> None:
        self._emit("pay_result", pid=pid_prefix, status=status)

    def verify_called(self, pid_prefix: str) -> None:
        self._emit("verify_called", pid=pid_prefix)

    def refund_initiated(self, pid_prefix: str, reason: str) -> None:
        self._emit("refund_initiated", pid=pid_prefix, reason=reason[:64])

    def refund_result(self, pid_prefix: str, status: str) -> None:
        self._emit("refund_result", pid=pid_prefix, status=status)

    def retry_attempt(self, attempt: int, path: str, error: str) -> None:
        self._emit("retry_attempt", attempt=attempt, path=path, error=error[:128])

    def circuit_state_change(self, old_state: str, new_state: str) -> None:
        self._emit("circuit_state_change", from_state=old_state, to_state=new_state)

    def rate_limit_exceeded(self, buyer: str) -> None:
        self._emit("rate_limit_exceeded", buyer=buyer)

    def unauthorized_refund_attempt(self, pid_prefix: str, caller: str) -> None:
        self._emit("unauthorized_refund_attempt", pid=pid_prefix, caller=caller[:8])


# ---------------------------------------------------------------------------
# CircuitBreaker — ASI08, REQ-05
# ---------------------------------------------------------------------------

class CircuitState(Enum):
    CLOSED    = "closed"
    OPEN      = "open"
    HALF_OPEN = "half_open"


@dataclass
class CircuitBreaker:
    """Three-state circuit breaker: CLOSED → OPEN → HALF_OPEN → CLOSED.

    After ``failure_threshold`` consecutive NetworkErrors, enters OPEN state
    and fast-fails all requests for ``cooldown_seconds``. Then enters HALF_OPEN
    to probe with one request. Success → CLOSED; failure → OPEN again.
    """

    failure_threshold: int = 5
    cooldown_seconds: float = 30.0
    _state: CircuitState = field(default=CircuitState.CLOSED, init=False)
    _failure_count: int = field(default=0, init=False)
    _last_failure_time: float = field(default=0.0, init=False)
    _audit: AuditLogger | None = field(default=None, init=False)

    def attach_audit(self, audit: AuditLogger) -> None:
        self._audit = audit

    def is_open(self) -> bool:
        """Return True if the circuit should block the request."""
        if self._state == CircuitState.OPEN:
            elapsed = time.monotonic() - self._last_failure_time
            if elapsed > self.cooldown_seconds:
                old = self._state.value
                self._state = CircuitState.HALF_OPEN
                if self._audit:
                    self._audit.circuit_state_change(old, CircuitState.HALF_OPEN.value)
                return False  # allow one probe
            return True
        return False

    def record_success(self) -> None:
        if self._state != CircuitState.CLOSED:
            old = self._state.value
            if self._audit:
                self._audit.circuit_state_change(old, CircuitState.CLOSED.value)
        self._failure_count = 0
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        self._failure_count += 1
        self._last_failure_time = time.monotonic()
        if self._failure_count >= self.failure_threshold and self._state != CircuitState.OPEN:
            old = self._state.value
            self._state = CircuitState.OPEN
            if self._audit:
                self._audit.circuit_state_change(old, CircuitState.OPEN.value)

    @property
    def state(self) -> CircuitState:
        return self._state
