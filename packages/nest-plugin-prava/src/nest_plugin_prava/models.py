"""
models.py — Immutable dataclasses for Prava API responses (v2).

All classes are frozen=True: hashable, safe to cache, impossible to mutate
after construction.
"""

from __future__ import annotations

from dataclasses import dataclass

# AgentId is a str alias from nest-core. Defined locally so the package
# builds in pure unit-test environments without nest-core installed.
AgentId = str


@dataclass(frozen=True)
class Quote:
    """Result of POST /sessions/quote."""

    quote_id: str
    buyer: AgentId
    seller: AgentId
    amount: float
    currency: str
    item: str
    expires_at: str  # ISO 8601 UTC string from Prava


@dataclass(frozen=True)
class PaymentResult:
    """Result of POST /sessions/{quote_id}/pay."""

    payment_id: str
    quote_id: str
    status: str             # "settled" | "pending" | "failed"
    visa_token_ref: str | None
    settled_at: str | None


@dataclass(frozen=True)
class PaymentStatus:
    """Result of GET /sessions/{payment_id}/status."""

    payment_id: str
    status: str             # "pending" | "settled" | "failed" | "refunded"
    checked_at: str


@dataclass(frozen=True)
class RefundResult:
    """Result of POST /sessions/{payment_id}/refund."""

    refund_id: str
    payment_id: str
    status: str             # "refunded" | "pending"
