"""
plugin.py — PravaPaymentsPlugin (v2 · Security-First)

Five concentric security layers:
  1. Input validation      (validation.py)
  2. Business security     (trust gate, ownership, rate limit, price guard)
  3. Resilient HTTP        (client.py — retry, circuit breaker)
  4. Response validation   (amount match check)
  5. Audit + scrubbing     (security.py — AuditLogger, ScrubFilter)

Registered as: nest.plugins.payments = prava
"""

from __future__ import annotations

import os
from collections import defaultdict
from typing import Any, Protocol, runtime_checkable

from .client import PravaClient
from .errors import (
    GoalHijackError,
    LowTrustError,
    RateLimitError,
    RefundNotAllowedError,
    UnauthorizedRefundError,
)
from .models import AgentId, PaymentResult, PaymentStatus, Quote, RefundResult
from .security import AuditLogger, SecretManager
from .validation import (
    validate_agent_id,
    validate_amount,
    validate_amount_match,
    validate_currency,
    validate_item,
    validate_quote_not_expired,
)

_MAX_PAYS_DEFAULT = 10


@runtime_checkable
class TrustPlugin(Protocol):
    """Structural interface for any NANDA Town trust plugin."""

    async def score(self, agent_id: AgentId) -> Any:
        """Return an object with a ``.score`` float attribute."""
        ...


class PravaPaymentsPlugin:
    """Prava Agentic Payments adapter — NANDA Town payments layer (v2).

    Parameters
    ----------
    api_key:
        Prava API key. Falls back to ``PRAVA_API_KEY`` env var.
    env:
        ``"sandbox"`` (default) or ``"production"``.
    """

    def __init__(
        self,
        api_key: str | None = None,
        env: str = "sandbox",
    ) -> None:
        raw = api_key or os.environ["PRAVA_API_KEY"]
        self._client = PravaClient(SecretManager(raw), env)
        self._audit = AuditLogger()
        self._quotes: dict[str, Quote] = {}
        # _payments stores (PaymentResult, original_buyer) for ownership checks
        self._payments: dict[str, tuple[PaymentResult, str]] = {}
        self._pay_counts: dict[str, int] = defaultdict(int)
        self._max_pays = int(os.environ.get("PRAVA_MAX_PAYS_PER_BUYER", str(_MAX_PAYS_DEFAULT)))

    # ------------------------------------------------------------------
    # Public API — nest-core payments layer interface
    # ------------------------------------------------------------------

    async def quote(
        self,
        buyer: AgentId,
        seller: AgentId,
        amount: float,
        currency: str,
        item: str,
    ) -> Quote:
        """Request a price quote from Prava.

        Layer 1 — validates all inputs before any network call.
        Layer 5 — emits audit events.
        """
        # Layer 1: input validation
        validate_agent_id(str(buyer), "buyer")
        validate_agent_id(str(seller), "seller")
        validate_amount(amount)
        validate_currency(currency)
        clean_item = validate_item(item)

        # Layer 5: audit
        self._audit.quote_requested(str(buyer), str(seller), amount, currency)

        resp = await self._client.post("/sessions/quote", {
            "buyer_id":         str(buyer),
            "seller_id":        str(seller),
            "amount":           amount,
            "currency":         currency,
            "item_description": clean_item,
        })

        q = Quote(
            quote_id=resp["quote_id"],
            buyer=buyer,
            seller=seller,
            amount=amount,
            currency=currency,
            item=clean_item,
            expires_at=resp["expires_at"],
        )
        self._quotes[q.quote_id] = q
        self._audit.quote_received(resp["quote_id"][:8], resp["expires_at"])
        return q

    async def pay(
        self,
        quote_id: str,
        buyer: AgentId,
        seller: AgentId,
        *,
        trust_plugin: TrustPlugin | None = None,
    ) -> PaymentResult:
        """Execute a payment with full security layer stack.

        Raises
        ------
        AgentIdValidationError  — invalid buyer/seller format
        RateLimitError          — buyer exceeded max pays (ASI02)
        LowTrustError           — seller trust score < 0.4
        GoalHijackError         — buyer/seller mismatch vs cached quote (ASI01)
        QuoteExpiredError       — quote TTL elapsed (local check)
        ValueError              — unknown quote_id
        PriceManipulationError  — Prava amount ≠ quoted amount (ASI02/PCI REQ-6)
        """
        # Layer 1: validate inputs
        validate_agent_id(str(buyer), "buyer")
        validate_agent_id(str(seller), "seller")

        # Layer 2a: rate limiter (ASI02)
        if self._pay_counts[str(buyer)] >= self._max_pays:
            self._audit.rate_limit_exceeded(str(buyer))
            raise RateLimitError(
                f"Buyer {buyer} exceeded max {self._max_pays} pay attempts in this session"
            )

        # Layer 2b: trust gate
        if trust_plugin is not None:
            score_obj = await trust_plugin.score(seller)
            score_val: float = float(score_obj.score)
            if score_val < 0.4:
                self._audit.trust_check_failed(str(seller), score_val)
                raise LowTrustError(
                    f"Seller {seller} trust score {score_val:.2f} is below 0.4 threshold"
                )
            self._audit.trust_check_passed(str(seller), score_val)

        # Layer 2c: ownership / goal hijack check (ASI01)
        quote = self._quotes.get(quote_id)
        if quote is None:
            raise ValueError(f"Unknown quote_id {quote_id!r}. Call quote() first.")

        if str(quote.buyer) != str(buyer):
            self._audit.goal_hijack_detected(str(quote.buyer), str(buyer))
            raise GoalHijackError(
                f"buyer mismatch: quote belongs to {str(quote.buyer)[:8]}***, "
                f"caller is {str(buyer)[:8]}*** — possible goal hijack"
            )
        if str(quote.seller) != str(seller):
            self._audit.goal_hijack_detected(str(quote.seller), str(seller))
            raise GoalHijackError(
                f"seller mismatch: quote targets {str(quote.seller)[:8]}***, "
                f"caller passed {str(seller)[:8]}*** — possible goal hijack"
            )

        # Layer 2d: local TTL check (avoids unnecessary Prava round-trip)
        validate_quote_not_expired(quote)

        # Layer 5: audit
        self._audit.pay_initiated(str(buyer), str(seller), quote.amount, quote.currency)

        # Layer 3: HTTP (retry, circuit breaker inside PravaClient)
        resp = await self._client.post(f"/sessions/{quote_id}/pay", {
            "buyer_id":  str(buyer),
            "seller_id": str(seller),
        })

        # Layer 4: response validation — price manipulation guard
        if "amount" in resp:
            validate_amount_match(quote, float(resp["amount"]))

        result = PaymentResult(
            payment_id=resp["payment_id"],
            quote_id=quote_id,
            status=resp["status"],
            visa_token_ref=resp.get("visa_token_ref"),
            settled_at=resp.get("settled_at"),
        )
        self._payments[result.payment_id] = (result, str(buyer))
        self._pay_counts[str(buyer)] += 1
        self._audit.pay_result(resp["payment_id"][:8], resp["status"])
        return result

    async def verify(self, payment_id: str) -> PaymentStatus:
        """Check payment status. Idempotent and safe to call repeatedly."""
        validate_agent_id(payment_id, "payment_id")
        self._audit.verify_called(payment_id[:8])
        resp = await self._client.get(f"/sessions/{payment_id}/status")
        return PaymentStatus(
            payment_id=payment_id,
            status=resp["status"],
            checked_at=resp.get("timestamp") or resp.get("checked_at", ""),
        )

    async def refund(
        self,
        payment_id: str,
        reason: str,
        *,
        buyer: AgentId | None = None,
    ) -> RefundResult:
        """Reverse a settled payment with ownership enforcement (ASI03).

        Parameters
        ----------
        buyer:
            When provided, must match the original buyer of the payment.
            Raises UnauthorizedRefundError if it doesn't match.
        """
        validate_agent_id(payment_id, "payment_id")

        entry = self._payments.get(payment_id)
        if entry is None:
            raise ValueError(f"Unknown payment_id {payment_id!r}")

        cached_result, original_buyer = entry

        # Layer 2: ownership check (ASI03)
        if buyer is not None and str(buyer) != original_buyer:
            self._audit.unauthorized_refund_attempt(payment_id[:8], str(buyer))
            raise UnauthorizedRefundError(
                f"Caller {str(buyer)[:8]}*** did not initiate payment "
                f"{payment_id[:8]}*** — refund denied"
            )

        if cached_result.status != "settled":
            raise RefundNotAllowedError(
                f"Payment status is '{cached_result.status}', not 'settled'"
            )

        self._audit.refund_initiated(payment_id[:8], reason)
        resp = await self._client.post(
            f"/sessions/{payment_id}/refund",
            {"reason": reason[:64]},
        )
        result = RefundResult(
            refund_id=resp["refund_id"],
            payment_id=payment_id,
            status=resp["status"],
        )
        self._audit.refund_result(payment_id[:8], resp["status"])
        return result
