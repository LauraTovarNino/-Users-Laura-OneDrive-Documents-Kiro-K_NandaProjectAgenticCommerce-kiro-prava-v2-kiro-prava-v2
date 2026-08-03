"""
test_validation.py — Unit tests for validation.py (v2).

All tests are pure Python — no network, no mocks needed.
"""

from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone

import pytest

from nest_plugin_prava.errors import (
    AgentIdValidationError,
    AmountValidationError,
    CurrencyValidationError,
    PriceManipulationError,
    QuoteExpiredError,
)
from nest_plugin_prava.models import Quote
from nest_plugin_prava.validation import (
    validate_agent_id,
    validate_amount,
    validate_amount_match,
    validate_currency,
    validate_item,
    validate_quote_not_expired,
)


# ---------------------------------------------------------------------------
# validate_amount
# ---------------------------------------------------------------------------

def test_amount_negative() -> None:
    with pytest.raises(AmountValidationError):
        validate_amount(-1.0)


def test_amount_zero() -> None:
    with pytest.raises(AmountValidationError):
        validate_amount(0.0)


def test_amount_over_max() -> None:
    with pytest.raises(AmountValidationError):
        validate_amount(10_001.00)


def test_amount_nan() -> None:
    with pytest.raises(AmountValidationError):
        validate_amount(math.nan)


def test_amount_inf() -> None:
    with pytest.raises(AmountValidationError):
        validate_amount(math.inf)


def test_amount_too_many_decimals() -> None:
    with pytest.raises(AmountValidationError):
        validate_amount(1.999)


def test_amount_valid() -> None:
    validate_amount(89.00)   # should not raise
    validate_amount(0.01)
    validate_amount(10_000.00)


# ---------------------------------------------------------------------------
# validate_currency
# ---------------------------------------------------------------------------

def test_currency_invalid() -> None:
    with pytest.raises(CurrencyValidationError):
        validate_currency("JPY")


def test_currency_empty() -> None:
    with pytest.raises(CurrencyValidationError):
        validate_currency("")


def test_currency_valid_all_allowed() -> None:
    for code in ("USD", "EUR", "GBP", "COP", "MXN", "BRL"):
        validate_currency(code)  # should not raise


# ---------------------------------------------------------------------------
# validate_agent_id
# ---------------------------------------------------------------------------

def test_agent_id_empty() -> None:
    with pytest.raises(AgentIdValidationError):
        validate_agent_id("", "buyer")


def test_agent_id_too_long() -> None:
    with pytest.raises(AgentIdValidationError):
        validate_agent_id("a" * 129, "buyer")


def test_agent_id_invalid_chars() -> None:
    with pytest.raises(AgentIdValidationError):
        validate_agent_id("buyer@domain.com", "buyer")


def test_agent_id_path_traversal_attempt() -> None:
    with pytest.raises(AgentIdValidationError):
        validate_agent_id("../../etc/passwd", "buyer")


def test_agent_id_sql_injection_attempt() -> None:
    with pytest.raises(AgentIdValidationError):
        validate_agent_id("buyer'; DROP TABLE payments;--", "buyer")


def test_agent_id_valid() -> None:
    validate_agent_id("buyer-0", "buyer")
    validate_agent_id("seller_ABC", "seller")
    validate_agent_id("agent123", "agent")


# ---------------------------------------------------------------------------
# validate_item
# ---------------------------------------------------------------------------

def test_item_strips_control_chars() -> None:
    result = validate_item("Headphones\x00\x1b[31m")
    assert "\x00" not in result
    assert "\x1b" not in result


def test_item_truncates() -> None:
    long_item = "x" * 300
    result = validate_item(long_item)
    assert len(result) == 256


def test_item_normal_string_unchanged() -> None:
    result = validate_item("USB Hub")
    assert result == "USB Hub"


# ---------------------------------------------------------------------------
# validate_quote_not_expired
# ---------------------------------------------------------------------------

def _make_quote(expires_at: str) -> Quote:
    return Quote(
        quote_id="q_test",
        buyer="buyer-0",
        seller="seller-0",
        amount=89.00,
        currency="USD",
        item="Headphones",
        expires_at=expires_at,
    )


def test_quote_not_expired() -> None:
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    validate_quote_not_expired(_make_quote(future))  # should not raise


def test_quote_expired() -> None:
    past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    with pytest.raises(QuoteExpiredError):
        validate_quote_not_expired(_make_quote(past))


def test_quote_expired_tz_naive() -> None:
    """Tz-naive timestamps are treated as UTC."""
    past = (datetime.utcnow() - timedelta(seconds=1)).isoformat()  # no tzinfo
    with pytest.raises(QuoteExpiredError):
        validate_quote_not_expired(_make_quote(past))


# ---------------------------------------------------------------------------
# validate_amount_match
# ---------------------------------------------------------------------------

def _make_quote_89() -> Quote:
    return _make_quote("2099-01-01T00:00:00Z")


def test_amount_match_exact() -> None:
    q = Quote("q_1", "b", "s", 89.00, "USD", "item", "2099-01-01T00:00:00Z")
    validate_amount_match(q, 89.00)  # should not raise


def test_amount_match_within_tolerance() -> None:
    q = Quote("q_1", "b", "s", 89.00, "USD", "item", "2099-01-01T00:00:00Z")
    validate_amount_match(q, 89.005)  # within $0.01 tolerance


def test_amount_match_manipulation() -> None:
    q = Quote("q_1", "b", "s", 89.00, "USD", "item", "2099-01-01T00:00:00Z")
    with pytest.raises(PriceManipulationError):
        validate_amount_match(q, 99.00)
