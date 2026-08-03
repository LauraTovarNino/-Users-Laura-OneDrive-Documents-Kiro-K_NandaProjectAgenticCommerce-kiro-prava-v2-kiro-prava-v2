# nest-payments-prava (v2)

Prava Agentic Payments adapter for NANDA Town — PCI DSS v4.0.1 + OWASP Agentic 2026 compliant.

---

## Install

```bash
pip install packages/nest-plugin-prava
# or editable with dev tools:
pip install -e "packages/nest-plugin-prava[dev]"
```

---

## Configure

| Variable | Required | Default | Description |
|---|---|---|---|
| `PRAVA_API_KEY` | ✅ | — | Prava Sandbox API key |
| `PRAVA_ENV` | No | `sandbox` | `sandbox` or `production` |
| `PRAVA_TIMEOUT_SEC` | No | `10` | Per-request timeout (seconds) |
| `PRAVA_MAX_RETRIES` | No | `3` | Max retry attempts on transient errors |
| `PRAVA_MAX_PAYS_PER_BUYER` | No | `10` | Per-buyer pay() limit per session (ASI02) |

```bash
export PRAVA_API_KEY="your-key-here"
```

---

## Use in a scenario

```yaml
layers:
  payments: prava
```

```bash
nest run scenarios/prava_commerce.yaml
nest report traces/prava_commerce.jsonl -o report.html
```

---

## Methods

| Method | Prava endpoint | Notes |
|---|---|---|
| `quote(buyer, seller, amount, currency, item)` | `POST /sessions/quote` | Validates all inputs; caches result |
| `pay(quote_id, buyer, seller, trust_plugin?)` | `POST /sessions/{id}/pay` | Trust gate + ownership check + price guard |
| `verify(payment_id)` | `GET /sessions/{id}/status` | Idempotent; retried on network errors |
| `refund(payment_id, reason, buyer?)` | `POST /sessions/{id}/refund` | Ownership enforced via buyer param |

---

## Failure handling

| Exception | Trigger | Behavior |
|---|---|---|
| `AuthError` | Prava 401 | Raised immediately, no retry |
| `InsufficientFundsError` | Prava 422 `insufficient_funds` | Raised immediately |
| `QuoteExpiredError` | Prava 422 or local TTL check | Raised immediately |
| `RefundNotAllowedError` | Prava 422 or non-settled status | Raised immediately |
| `NetworkError` | Timeout/connect after all retries | Raised with `__cause__` |
| `CircuitOpenError` | Circuit breaker OPEN | Fast-fail, no HTTP call |
| `LowTrustError` | Seller trust score < 0.4 | Raised before Prava call |
| `GoalHijackError` | buyer/seller mismatch (ASI01) | Raised before Prava call |
| `RateLimitError` | Buyer exceeds pay limit (ASI02) | Raised before Prava call |
| `PriceManipulationError` | Prava returns wrong amount (ASI02) | Raised after Prava response |
| `UnauthorizedRefundError` | Refund caller ≠ original buyer (ASI03) | Raised before Prava call |
| `AmountValidationError` | Invalid amount | Raised at input validation |
| `CurrencyValidationError` | Currency not in allowlist | Raised at input validation |
| `AgentIdValidationError` | Invalid agent ID format | Raised at input validation |

---

## Security

### Standards applied
- **PCI DSS v4.0.1** — REQ-3 (no CHD storage), REQ-4 (TLS enforced), REQ-6 (input validation, price guard), REQ-7 (SecretStr), REQ-8 (auth on every call), REQ-10 (AuditLogger JSONL)
- **OWASP Agentic Top 10 2026** — ASI01 (goal hijack detection), ASI02 (rate limit + price guard), ASI03 (refund ownership), ASI08 (circuit breaker)

### Key controls
- `SecretStr` wraps the API key — never stored as plain string
- `ScrubFilter` scrubs all log output before write (PANs, token refs, bearer tokens)
- `AuditLogger` writes JSONL events to `audit.jsonl` — all payment IDs truncated to 8 chars
- TLS `verify=True` hardcoded in `client.py` — cannot be disabled via config

### Production gaps (documented in SECURITY.md)
- Certificate pinning requires HSM or custom trust store
- Key rotation requires Vault or AWS Secrets Manager
- Audit log tamper-proofing requires SIEM ingestion

---

## Scenario

`scenarios/prava_commerce.yaml` exercises 8 scenarios in one 5-round run:

| # | Scenario | Error raised |
|---|---|---|
| 1 | Normal success | — |
| 2 | Insufficient funds | `InsufficientFundsError` |
| 3 | Quote expired | `QuoteExpiredError` |
| 4 | Network timeout → retry | `NetworkError` (recovered) |
| 5 | Refund lifecycle | — |
| 6 | Trust gate rejection | `LowTrustError` |
| 7 | Price manipulation | `PriceManipulationError` |
| 8 | Goal hijack attempt | `GoalHijackError` |

---

## Tests

```bash
# Unit tests (zero network, coverage ≥ 90%)
pytest tests/test_plugin.py tests/test_client.py \
       tests/test_security.py tests/test_validation.py \
       --cov=nest_plugin_prava --cov-fail-under=90 -v

# Integration tests (requires PRAVA_API_KEY)
pytest tests/test_integration.py -m integration -v

# Static analysis
mypy --strict src/nest_plugin_prava/
ruff check src/ tests/
```

---

## Trust gate

`pay()` accepts an optional `trust_plugin` keyword argument. When provided,
`await trust_plugin.score(seller)` is called before any Prava request. If the
score is below `0.4`, `LowTrustError` is raised and no HTTP call is made.

```python
result = await plugin.pay(quote_id, buyer, seller, trust_plugin=my_trust_plugin)
```
