"""
prava_responses.py — Canned Prava API response dicts for unit tests (v2).
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Success responses
# ---------------------------------------------------------------------------

QUOTE_RESPONSE: dict = {
    "quote_id":   "q_test_abc12345",
    "expires_at": "2099-08-03T12:00:00Z",  # far future — never expires in tests
}

PAY_RESPONSE_SETTLED: dict = {
    "payment_id":     "pay_test_xyz78901",
    "status":         "settled",
    "amount":         89.00,
    "visa_token_ref": "tok_mock_ref_001",
    "settled_at":     "2026-08-03T12:01:00Z",
}

VERIFY_RESPONSE_SETTLED: dict = {
    "status":    "settled",
    "timestamp": "2026-08-03T12:01:30Z",
}

REFUND_RESPONSE: dict = {
    "refund_id":  "ref_test_001abcde",
    "payment_id": "pay_test_xyz78901",
    "status":     "refunded",
}

# ---------------------------------------------------------------------------
# Error response bodies (as returned by Prava on 422)
# ---------------------------------------------------------------------------

INSUFFICIENT_FUNDS_422: dict = {
    "error":   "insufficient_funds",
    "message": "Buyer account balance is insufficient for this transaction.",
}

QUOTE_EXPIRED_422: dict = {
    "error":   "quote_expired",
    "message": "The quote TTL has elapsed. Request a new quote.",
}

REFUND_NOT_ALLOWED_422: dict = {
    "error":   "refund_not_allowed",
    "message": "Refund is only allowed on settled payments.",
}

AUTH_401: dict = {
    "error":   "unauthorized",
    "message": "Invalid or expired API key.",
}
