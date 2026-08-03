"""
validation.py — Input validation for all Prava plugin operations.

PCI DSS v4.0.1 REQ-6 controls: every field validated before reaching Prava.
All validators raise typed subclasses of ValidationError — never bare Exception.
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone

from .errors import (
    AgentIdValidationError,
    AmountValidationError,
    CurrencyValidationError,
    PriceManipulationError,
    QuoteExpiredError,
)
from .models import Quote

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_TRANSACTION_AMOUNT: float = 10_000.00
ALLOWED_CURRENCIES: frozenset[str] = frozenset({"USD", "EUR", "GBP", "COP", "MXN", "BRL"})
MAX_AGENT_ID_LENGTH: int = 128
AGENT_ID_PATTERN: re.Pattern[str] = re.compile(r'^[a-zA-Z0-9\-_]+$')
MAX_ITEM_LENGTH: int = 256
AMOUNT_TOLERANCE: float = 0.01


# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------

def validate_amount(amount: float) -> None:
    """Validate a payment amount.

    Rules: finite, positive, ≤ MAX_TRANSACTION_AMOUNT, ≤ 2 decimal places.

    Raises
    ------
    AmountValidationError
    """
    if math.isnan(amount) or math.isinf(amount):
        raise AmountValidationError("Amount must be a finite number")
    if amount <= 0:
        raise AmountValidationError(f"Amount must be positive, got {amount}")
    if amount > MAX_TRANSACTION_AMOUNT:
        raise AmountValidationError(
            f"Amount {amount} exceeds maximum {MAX_TRANSACTION_AMOUNT}"
        )
    if round(amount, 2) != amount:
        raise AmountValidationError(
            f"Amount must have at most 2 decimal places, got {amount}"
        )


def validate_currency(currency: str) -> None:
    """Validate a currency code against the allowlist.

    Raises
    ------
    CurrencyValidationError
    """
    if currency not in ALLOWED_CURRENCIES:
        raise CurrencyValidationError(
            f"Currency '{currency}' is not in the allowed list: "
            f"{sorted(ALLOWED_CURRENCIES)}"
        )


def validate_agent_id(agent_id: str, field_name: str = "agent_id") -> None:
    """Validate an agent identifier.

    Rules: non-empty, ≤ 128 chars, only alphanumeric + hyphen + underscore.

    Raises
    ------
    AgentIdValidationError
    """
    if not agent_id:
        raise AgentIdValidationError(f"{field_name} cannot be empty")
    if len(agent_id) > MAX_AGENT_ID_LENGTH:
        raise AgentIdValidationError(
            f"{field_name} too long ({len(agent_id)} > {MAX_AGENT_ID_LENGTH})"
        )
    if not AGENT_ID_PATTERN.match(agent_id):
        raise AgentIdValidationError(
            f"{field_name} contains invalid characters "
            "(only alphanumeric, hyphen, underscore allowed)"
        )


def validate_item(item: str) -> str:
    """Strip control characters and truncate item description.

    Returns the cleaned string (never raises).
    """
    cleaned = "".join(c for c in item if c.isprintable())
    return cleaned[:MAX_ITEM_LENGTH]


def validate_quote_not_expired(quote: Quote) -> None:
    """Check that a quote's TTL has not elapsed.

    Parses ``quote.expires_at`` as ISO 8601. Handles both tz-aware and
    tz-naive timestamps (naive treated as UTC).

    Raises
    ------
    QuoteExpiredError
    """
    expires = datetime.fromisoformat(quote.expires_at)
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) >= expires:
        raise QuoteExpiredError(
            f"Quote {quote.quote_id[:8]}*** expired at {quote.expires_at}"
        )


def validate_amount_match(quote: Quote, response_amount: float) -> None:
    """Verify Prava did not silently change the amount (price manipulation guard).

    Tolerance: $0.01 to account for floating-point rounding.

    Raises
    ------
    PriceManipulationError
    """
    if abs(response_amount - quote.amount) > AMOUNT_TOLERANCE:
        raise PriceManipulationError(
            f"Price mismatch: quoted {quote.amount} but Prava returned {response_amount}"
        )
