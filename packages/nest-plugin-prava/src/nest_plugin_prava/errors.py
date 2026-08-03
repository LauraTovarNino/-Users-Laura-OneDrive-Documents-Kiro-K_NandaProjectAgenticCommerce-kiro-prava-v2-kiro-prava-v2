"""
errors.py — Complete 14-class typed exception hierarchy (v2).

Hierarchy
---------
PravaError (base)
├── NetworkError            — timeout/connect error after all retries
├── CircuitOpenError        — circuit breaker is OPEN, fast-failing
├── AuthError               — 401 from Prava, invalid API key
├── QuoteExpiredError       — quote TTL elapsed
├── InsufficientFundsError  — buyer balance/limit insufficient
├── RefundNotAllowedError   — refund on non-settled payment
├── GoalHijackError         — buyer/seller mismatch on pay() (ASI01)
├── RateLimitError          — per-buyer pay() limit exceeded (ASI02)
├── PriceManipulationError  — Prava amount ≠ quote amount (ASI02/PCI REQ-6)
├── UnauthorizedRefundError — refund caller ≠ original buyer (ASI03)
├── LowTrustError           — seller trust score < 0.4
└── ValidationError
    ├── AmountValidationError
    ├── CurrencyValidationError
    └── AgentIdValidationError
"""

from __future__ import annotations


class PravaError(Exception):
    """Base class for all Prava adapter errors."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


# ---------------------------------------------------------------------------
# Network / infrastructure
# ---------------------------------------------------------------------------

class NetworkError(PravaError):
    """Raised after all retry attempts are exhausted due to transient errors."""


class CircuitOpenError(PravaError):
    """Raised when the circuit breaker is OPEN — Prava is considered unavailable."""


class AuthError(PravaError):
    """Raised on HTTP 401 — invalid or expired API key. No retry."""


# ---------------------------------------------------------------------------
# Prava API business errors
# ---------------------------------------------------------------------------

class QuoteExpiredError(PravaError):
    """Raised when a quote's TTL has elapsed before pay() was called."""


class InsufficientFundsError(PravaError):
    """Raised when the buyer's account limit or balance is insufficient."""


class RefundNotAllowedError(PravaError):
    """Raised when refund() is called on a payment not in 'settled' state."""


# ---------------------------------------------------------------------------
# Security errors — detected by plugin before or after Prava call
# ---------------------------------------------------------------------------

class GoalHijackError(PravaError):
    """Raised when buyer/seller in pay() call don't match the cached quote (ASI01)."""


class RateLimitError(PravaError):
    """Raised when a buyer exceeds PRAVA_MAX_PAYS_PER_BUYER in one session (ASI02)."""


class PriceManipulationError(PravaError):
    """Raised when Prava returns an amount differing from the quoted amount (ASI02/PCI REQ-6)."""


class UnauthorizedRefundError(PravaError):
    """Raised when the refund caller did not initiate the original payment (ASI03)."""


class LowTrustError(PravaError):
    """Raised when a seller's trust score is below the 0.4 threshold."""


# ---------------------------------------------------------------------------
# Validation errors — raised before any network call
# ---------------------------------------------------------------------------

class ValidationError(PravaError):
    """Base class for input validation failures."""


class AmountValidationError(ValidationError):
    """Raised for invalid payment amounts (negative, too large, NaN, bad precision)."""


class CurrencyValidationError(ValidationError):
    """Raised for currency codes not in the ALLOWED_CURRENCIES allowlist."""


class AgentIdValidationError(ValidationError):
    """Raised for agent IDs that are empty, too long, or contain invalid characters."""
