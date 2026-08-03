"""
test_integration.py — Integration tests against real Prava Sandbox (v2).

Skipped automatically when PRAVA_API_KEY is not set.

Run:
    PRAVA_API_KEY=your-key pytest tests/test_integration.py -m integration -v
"""

from __future__ import annotations

import logging
import os

import pytest

from nest_plugin_prava.models import PaymentResult, PaymentStatus, Quote, RefundResult
from nest_plugin_prava.plugin import PravaPaymentsPlugin

_PRAVA_API_KEY = os.environ.get("PRAVA_API_KEY", "")
_SKIP_REASON = "PRAVA_API_KEY environment variable is not set"

pytestmark = pytest.mark.integration


@pytest.mark.asyncio
@pytest.mark.skipif(not _PRAVA_API_KEY, reason=_SKIP_REASON)
async def test_full_payment_lifecycle() -> None:
    """Quote → Pay → Verify → Refund against Prava Sandbox.

    Also verifies that the audit log contains no CHD.
    """
    import re

    plugin = PravaPaymentsPlugin(api_key=_PRAVA_API_KEY, env="sandbox")
    buyer  = "integration-buyer-0"
    seller = "integration-seller-0"

    # Capture audit log output
    audit_records: list[str] = []
    handler = logging.handlers.MemoryHandler(capacity=1000, flushLevel=logging.CRITICAL)

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            audit_records.append(self.format(record))

    capture = Capture()
    logging.getLogger("prava.audit").addHandler(capture)

    try:
        # Step 1: Quote
        quote = await plugin.quote(buyer, seller, 1.00, "USD", "Integration Test Item")
        assert isinstance(quote, Quote)
        assert quote.quote_id
        assert quote.expires_at
        assert quote.amount == 1.00

        # Step 2: Pay
        payment = await plugin.pay(quote.quote_id, buyer, seller)
        assert isinstance(payment, PaymentResult)
        assert payment.payment_id
        assert payment.quote_id == quote.quote_id
        assert payment.status in ("settled", "pending")

        # Step 3: Verify
        status = await plugin.verify(payment.payment_id)
        assert isinstance(status, PaymentStatus)
        assert status.payment_id == payment.payment_id
        assert status.status in ("settled", "pending", "failed")
        assert status.checked_at

        # Step 4: Refund (only if settled)
        if status.status == "settled":
            refund = await plugin.refund(
                payment.payment_id,
                "Integration test refund",
                buyer=buyer,
            )
            assert isinstance(refund, RefundResult)
            assert refund.refund_id
            assert refund.payment_id == payment.payment_id
            assert refund.status in ("refunded", "pending")

    finally:
        logging.getLogger("prava.audit").removeHandler(capture)

    # Verify audit log has no CHD
    combined = "\n".join(audit_records)
    assert not re.search(r'\b\d{16}\b', combined), "PAN found in audit log"
    assert "Bearer " not in combined, "Bearer token found in audit log"
    assert '"cvv"' not in combined, "CVV found in audit log"


# Need to import logging.handlers at module level for the test
import logging.handlers  # noqa: E402
