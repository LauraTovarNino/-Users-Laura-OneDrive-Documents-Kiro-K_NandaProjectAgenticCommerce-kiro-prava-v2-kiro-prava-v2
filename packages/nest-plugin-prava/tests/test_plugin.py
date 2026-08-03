"""
test_plugin.py — Unit tests for PravaPaymentsPlugin (v2).

All HTTP mocked via patch. Zero network calls.
Covers: happy paths, validation, trust gate, goal hijack, price manipulation,
rate limit, unauthorized refund, error propagation.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from nest_plugin_prava.errors import (
    AgentIdValidationError,
    GoalHijackError,
    InsufficientFundsError,
    LowTrustError,
    PriceManipulationError,
    QuoteExpiredError,
    RateLimitError,
    RefundNotAllowedError,
    UnauthorizedRefundError,
)
from nest_plugin_prava.models import Quote
from nest_plugin_prava.plugin import PravaPaymentsPlugin

from tests.fixtures.prava_responses import (
    INSUFFICIENT_FUNDS_422,
    PAY_RESPONSE_SETTLED,
    QUOTE_EXPIRED_422,
    QUOTE_RESPONSE,
    REFUND_RESPONSE,
    VERIFY_RESPONSE_SETTLED,
)

BUYER  = "buyer-0"
SELLER = "seller-0"


def make_plugin() -> PravaPaymentsPlugin:
    return PravaPaymentsPlugin(api_key="test-key-abcdefgh")


def _pre_load_quote(plugin: PravaPaymentsPlugin, expires_at: str = "2099-01-01T00:00:00Z") -> str:
    q = Quote(
        quote_id=QUOTE_RESPONSE["quote_id"],
        buyer=BUYER, seller=SELLER,
        amount=89.00, currency="USD", item="Headphones",
        expires_at=expires_at,
    )
    plugin._quotes[q.quote_id] = q
    return q.quote_id


def _pre_load_settled_payment(plugin: PravaPaymentsPlugin, quote_id: str) -> str:
    from nest_plugin_prava.models import PaymentResult
    result = PaymentResult(
        payment_id=PAY_RESPONSE_SETTLED["payment_id"],
        quote_id=quote_id,
        status="settled",
        visa_token_ref=None,
        settled_at="2026-08-03T12:01:00Z",
    )
    plugin._payments[result.payment_id] = (result, BUYER)
    return result.payment_id


# ---------------------------------------------------------------------------
# Happy paths
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_quote_success() -> None:
    plugin = make_plugin()
    with patch.object(plugin._client, "post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = QUOTE_RESPONSE
        quote = await plugin.quote(BUYER, SELLER, 89.00, "USD", "Headphones")

    assert quote.quote_id == QUOTE_RESPONSE["quote_id"]
    assert quote.amount == 89.00
    assert plugin._quotes[quote.quote_id] == quote


@pytest.mark.asyncio
async def test_pay_success() -> None:
    plugin = make_plugin()
    quote_id = _pre_load_quote(plugin)

    with patch.object(plugin._client, "post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = PAY_RESPONSE_SETTLED
        result = await plugin.pay(quote_id, BUYER, SELLER)

    assert result.status == "settled"
    assert result.payment_id == PAY_RESPONSE_SETTLED["payment_id"]


@pytest.mark.asyncio
async def test_verify_success() -> None:
    plugin = make_plugin()
    with patch.object(plugin._client, "get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = VERIFY_RESPONSE_SETTLED
        status = await plugin.verify(PAY_RESPONSE_SETTLED["payment_id"])

    assert status.status == "settled"
    assert status.checked_at == VERIFY_RESPONSE_SETTLED["timestamp"]


@pytest.mark.asyncio
async def test_refund_success() -> None:
    plugin = make_plugin()
    quote_id = _pre_load_quote(plugin)
    payment_id = _pre_load_settled_payment(plugin, quote_id)

    with patch.object(plugin._client, "post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = REFUND_RESPONSE
        result = await plugin.refund(payment_id, "Customer request", buyer=BUYER)

    assert result.status == "refunded"
    assert result.refund_id == REFUND_RESPONSE["refund_id"]


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_quote_invalid_amount_negative() -> None:
    plugin = make_plugin()
    with pytest.raises(Exception):  # AmountValidationError
        await plugin.quote(BUYER, SELLER, -1.0, "USD", "item")


@pytest.mark.asyncio
async def test_quote_invalid_currency() -> None:
    plugin = make_plugin()
    with pytest.raises(Exception):  # CurrencyValidationError
        await plugin.quote(BUYER, SELLER, 10.00, "JPY", "item")


@pytest.mark.asyncio
async def test_pay_invalid_agent_id() -> None:
    plugin = make_plugin()
    with pytest.raises(AgentIdValidationError):
        await plugin.pay("valid-quote", "buyer with spaces!", SELLER)


# ---------------------------------------------------------------------------
# Trust gate
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_pay_trust_gate_rejects_low_score() -> None:
    plugin = make_plugin()
    quote_id = _pre_load_quote(plugin)
    trust = MagicMock()
    trust.score = AsyncMock(return_value=SimpleNamespace(score=0.3))

    with patch.object(plugin._client, "post", new_callable=AsyncMock) as mock_post:
        with pytest.raises(LowTrustError):
            await plugin.pay(quote_id, BUYER, SELLER, trust_plugin=trust)
        mock_post.assert_not_awaited()


@pytest.mark.asyncio
async def test_pay_trust_gate_passes_high_score() -> None:
    plugin = make_plugin()
    quote_id = _pre_load_quote(plugin)
    trust = MagicMock()
    trust.score = AsyncMock(return_value=SimpleNamespace(score=0.9))

    with patch.object(plugin._client, "post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = PAY_RESPONSE_SETTLED
        result = await plugin.pay(quote_id, BUYER, SELLER, trust_plugin=trust)

    assert result.status == "settled"


# ---------------------------------------------------------------------------
# Goal hijack detection (ASI01)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_pay_goal_hijack_buyer_mismatch() -> None:
    plugin = make_plugin()
    quote_id = _pre_load_quote(plugin)  # quote belongs to BUYER

    with pytest.raises(GoalHijackError):
        await plugin.pay(quote_id, "attacker-agent", SELLER)


@pytest.mark.asyncio
async def test_pay_goal_hijack_seller_mismatch() -> None:
    plugin = make_plugin()
    quote_id = _pre_load_quote(plugin)  # quote targets SELLER

    with pytest.raises(GoalHijackError):
        await plugin.pay(quote_id, BUYER, "fake-seller")


# ---------------------------------------------------------------------------
# Price manipulation detection (ASI02 / PCI REQ-6)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_pay_price_manipulation_detected() -> None:
    plugin = make_plugin()
    quote_id = _pre_load_quote(plugin)

    manipulated_response = dict(PAY_RESPONSE_SETTLED)
    manipulated_response["amount"] = 999.00  # quoted was 89.00

    with patch.object(plugin._client, "post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = manipulated_response
        with pytest.raises(PriceManipulationError):
            await plugin.pay(quote_id, BUYER, SELLER)


# ---------------------------------------------------------------------------
# Rate limit (ASI02)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_pay_rate_limit_exceeded() -> None:
    plugin = make_plugin()
    plugin._max_pays = 2
    plugin._pay_counts[BUYER] = 2  # already at limit

    _pre_load_quote(plugin)
    quote_id = QUOTE_RESPONSE["quote_id"]

    with pytest.raises(RateLimitError):
        await plugin.pay(quote_id, BUYER, SELLER)


# ---------------------------------------------------------------------------
# Expired quote (local check)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_pay_quote_expired_local() -> None:
    plugin = make_plugin()
    # Pre-load an already-expired quote
    quote_id = _pre_load_quote(plugin, expires_at="2000-01-01T00:00:00Z")

    with pytest.raises(QuoteExpiredError):
        await plugin.pay(quote_id, BUYER, SELLER)


# ---------------------------------------------------------------------------
# Unauthorized refund (ASI03)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_refund_unauthorized_buyer() -> None:
    plugin = make_plugin()
    quote_id = _pre_load_quote(plugin)
    payment_id = _pre_load_settled_payment(plugin, quote_id)

    with pytest.raises(UnauthorizedRefundError):
        await plugin.refund(payment_id, "test", buyer="attacker-agent")


@pytest.mark.asyncio
async def test_refund_not_settled() -> None:
    """Refund on a non-settled payment raises RefundNotAllowedError."""
    plugin = make_plugin()
    from nest_plugin_prava.models import PaymentResult
    result = PaymentResult(
        payment_id="pay_pending_001",
        quote_id="q_1",
        status="pending",
        visa_token_ref=None,
        settled_at=None,
    )
    plugin._payments[result.payment_id] = (result, BUYER)

    with pytest.raises(RefundNotAllowedError):
        await plugin.refund(result.payment_id, "test", buyer=BUYER)


# ---------------------------------------------------------------------------
# Error propagation from Prava
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_pay_insufficient_funds() -> None:
    plugin = make_plugin()
    quote_id = _pre_load_quote(plugin)

    with patch.object(plugin._client, "post", new_callable=AsyncMock) as mock_post:
        mock_post.side_effect = InsufficientFundsError(
            INSUFFICIENT_FUNDS_422["message"], status_code=422
        )
        with pytest.raises(InsufficientFundsError):
            await plugin.pay(quote_id, BUYER, SELLER)


@pytest.mark.asyncio
async def test_pay_quote_expired_from_prava() -> None:
    plugin = make_plugin()
    quote_id = _pre_load_quote(plugin)

    with patch.object(plugin._client, "post", new_callable=AsyncMock) as mock_post:
        mock_post.side_effect = QuoteExpiredError(
            QUOTE_EXPIRED_422["message"], status_code=422
        )
        with pytest.raises(QuoteExpiredError):
            await plugin.pay(quote_id, BUYER, SELLER)
