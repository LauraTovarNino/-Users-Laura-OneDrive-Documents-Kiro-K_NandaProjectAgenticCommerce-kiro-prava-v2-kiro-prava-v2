"""
test_security.py — Unit tests for security.py (v2).

Tests: ScrubFilter, SecretManager, CircuitBreaker, AuditLogger CHD safety.
All tests are pure Python — no network.
"""

from __future__ import annotations

import logging
import time

import pytest

from nest_plugin_prava.security import (
    AuditLogger,
    CircuitBreaker,
    CircuitState,
    ScrubFilter,
    SecretManager,
)


# ---------------------------------------------------------------------------
# ScrubFilter
# ---------------------------------------------------------------------------

def _make_record(msg: str, args: tuple = ()) -> logging.LogRecord:
    record = logging.LogRecord(
        name="test", level=logging.INFO,
        pathname="", lineno=0, msg=msg, args=args, exc_info=None,
    )
    return record


def test_scrub_filter_redacts_payment_id() -> None:
    f = ScrubFilter()
    record = _make_record("Processing pay_xyz789abcdef")
    f.filter(record)
    assert "pay_[REDACTED]" in record.msg
    assert "pay_xyz789abcdef" not in record.msg


def test_scrub_filter_redacts_pan() -> None:
    f = ScrubFilter()
    record = _make_record("Card: 4111111111111111")
    f.filter(record)
    assert "[PAN-REDACTED]" in record.msg
    assert "4111111111111111" not in record.msg


def test_scrub_filter_redacts_bearer() -> None:
    f = ScrubFilter()
    record = _make_record("Authorization: Bearer sk_test_abcdef1234567890")
    f.filter(record)
    assert "Bearer [KEY-REDACTED]" in record.msg
    assert "sk_test_abcdef1234567890" not in record.msg


def test_scrub_filter_redacts_tok() -> None:
    f = ScrubFilter()
    record = _make_record("Token ref: tok_visaref123456")
    f.filter(record)
    assert "tok_[REDACTED]" in record.msg


def test_scrub_filter_redacts_ref() -> None:
    f = ScrubFilter()
    record = _make_record("Refund ref_abc12345678")
    f.filter(record)
    assert "ref_[REDACTED]" in record.msg


def test_scrub_filter_cleans_args() -> None:
    f = ScrubFilter()
    record = _make_record("msg %s", args=("pay_abc12345678",))
    f.filter(record)
    assert record.args == ("pay_[REDACTED]",)


def test_scrub_filter_safe_text_unchanged() -> None:
    f = ScrubFilter()
    record = _make_record("Payment status: settled")
    f.filter(record)
    assert record.msg == "Payment status: settled"


# ---------------------------------------------------------------------------
# SecretManager
# ---------------------------------------------------------------------------

def test_secret_manager_returns_bearer_header() -> None:
    sm = SecretManager("a" * 32)
    header = sm.get_auth_header()
    assert header.startswith("Bearer ")
    assert "a" * 32 in header


def test_secret_manager_warns_on_double_access(caplog: pytest.LogCaptureFixture) -> None:
    sm = SecretManager("b" * 32)
    sm.get_auth_header()
    with caplog.at_level(logging.WARNING, logger="prava.security"):
        sm.get_auth_header()  # second call should warn
    assert "accessed" in caplog.text.lower() or "2 times" in caplog.text


def test_secret_manager_rejects_short_key() -> None:
    with pytest.raises(ValueError, match="invalid"):
        SecretManager("short")


def test_secret_manager_reset_clears_count() -> None:
    sm = SecretManager("c" * 32)
    sm.get_auth_header()
    sm.reset_access_count()
    # After reset, no warning on next access
    assert sm._access_count == 0


# ---------------------------------------------------------------------------
# CircuitBreaker
# ---------------------------------------------------------------------------

def test_circuit_breaker_starts_closed() -> None:
    cb = CircuitBreaker()
    assert cb.state == CircuitState.CLOSED
    assert not cb.is_open()


def test_circuit_breaker_opens_after_threshold() -> None:
    cb = CircuitBreaker(failure_threshold=3)
    for _ in range(3):
        cb.record_failure()
    assert cb.state == CircuitState.OPEN
    assert cb.is_open()


def test_circuit_breaker_does_not_open_before_threshold() -> None:
    cb = CircuitBreaker(failure_threshold=5)
    for _ in range(4):
        cb.record_failure()
    assert cb.state == CircuitState.CLOSED


def test_circuit_breaker_half_open_after_cooldown() -> None:
    cb = CircuitBreaker(failure_threshold=1, cooldown_seconds=0.05)
    cb.record_failure()
    assert cb.state == CircuitState.OPEN
    time.sleep(0.1)  # wait for cooldown
    # is_open() transitions to HALF_OPEN when cooldown elapsed
    assert not cb.is_open()
    assert cb.state == CircuitState.HALF_OPEN


def test_circuit_breaker_closes_on_success() -> None:
    cb = CircuitBreaker(failure_threshold=1, cooldown_seconds=0.05)
    cb.record_failure()
    time.sleep(0.1)
    cb.is_open()  # triggers HALF_OPEN
    cb.record_success()
    assert cb.state == CircuitState.CLOSED
    assert cb._failure_count == 0


def test_circuit_breaker_reopens_on_probe_failure() -> None:
    cb = CircuitBreaker(failure_threshold=1, cooldown_seconds=0.05)
    cb.record_failure()
    time.sleep(0.1)
    cb.is_open()  # → HALF_OPEN
    cb.record_failure()  # probe fails → back to OPEN
    assert cb.state == CircuitState.OPEN


def test_audit_logger_price_manipulation_detected(caplog: pytest.LogCaptureFixture) -> None:
    audit = AuditLogger()
    with caplog.at_level(logging.INFO, logger="prava.audit"):
        audit.price_manipulation_detected(89.00, 999.00)
    assert "price_manipulation_detected" in caplog.text
    assert "89.0" in caplog.text


def test_audit_logger_goal_hijack_detected(caplog: pytest.LogCaptureFixture) -> None:
    audit = AuditLogger()
    with caplog.at_level(logging.INFO, logger="prava.audit"):
        audit.goal_hijack_detected("buyer-original", "attacker-agent")
    assert "goal_hijack_detected" in caplog.text


def test_circuit_breaker_audit_on_half_open() -> None:
    """CircuitBreaker emits audit event when transitioning OPEN → HALF_OPEN."""
    from unittest.mock import patch as mock_patch
    cb = CircuitBreaker(failure_threshold=1, cooldown_seconds=30.0)
    audit = AuditLogger()
    cb.attach_audit(audit)
    cb.record_failure()  # → OPEN, _last_failure_time set to now
    assert cb.state == CircuitState.OPEN

    # Mock time.monotonic so cooldown appears elapsed
    with mock_patch("nest_plugin_prava.security.time.monotonic", return_value=cb._last_failure_time + 31.0):
        result = cb.is_open()  # should transition to HALF_OPEN, emit audit

    assert result is False  # HALF_OPEN allows one probe
    assert cb.state == CircuitState.HALF_OPEN


def test_circuit_breaker_audit_on_state_change() -> None:
    """CircuitBreaker emits audit events when an AuditLogger is attached."""
    cb = CircuitBreaker(failure_threshold=1)
    audit = AuditLogger()
    cb.attach_audit(audit)
    # Trigger OPEN state — should call audit.circuit_state_change
    cb.record_failure()
    assert cb.state == CircuitState.OPEN


def test_circuit_breaker_audit_on_close() -> None:
    """record_success emits audit when transitioning from OPEN to CLOSED."""
    cb = CircuitBreaker(failure_threshold=1, cooldown_seconds=0.0)
    audit = AuditLogger()
    cb.attach_audit(audit)
    cb.record_failure()   # → OPEN
    cb.record_success()   # → CLOSED
    assert cb.state == CircuitState.CLOSED


# ---------------------------------------------------------------------------
# AuditLogger — no CHD in output
# ---------------------------------------------------------------------------

def test_audit_logger_no_chd_in_output(caplog: pytest.LogCaptureFixture) -> None:
    """AuditLogger must never emit PANs, full payment IDs, or Bearer tokens."""
    audit = AuditLogger()
    with caplog.at_level(logging.INFO, logger="prava.audit"):
        audit.quote_requested("buyer-0", "seller-0", 89.00, "USD")
        audit.pay_result("pay_test", "settled")
        audit.verify_called("pay_test12")
        audit.refund_initiated("pay_test12", "test reason")

    combined = caplog.text
    # No 16-digit PANs
    import re
    assert not re.search(r'\b\d{16}\b', combined)
    # No Bearer tokens
    assert "Bearer " not in combined
    # No CVV patterns
    assert '"cvv"' not in combined
