# Tasks — nest-payments-prava (v2 · Security-First)

---

## Wave 1 — Skeleton + error hierarchy

- [ ] **TASK-01** Create package structure
  - `packages/nest-plugin-prava/` with `pyproject.toml`, `README.md`, `SECURITY.md`
  - `pyproject.toml`: dependencies `nest-core`, `httpx>=0.27`, `pydantic>=2.0`; dev extras `pytest`, `pytest-asyncio`, `pytest-cov`, `mypy`, `ruff`; entry point `nest.plugins.payments = prava`
  - `SECURITY.md`: vulnerability reporting policy, production gaps (certificate pinning, HSM), contact method

- [ ] **TASK-02** Create `models.py`
  - Four `@dataclass(frozen=True)`: `Quote`, `PaymentResult`, `PaymentStatus`, `RefundResult`
  - All fields fully typed; `AgentId` from `nest_core.types`
  - `Quote` includes: `quote_id`, `buyer`, `seller`, `amount`, `currency`, `item`, `expires_at`
  - `PaymentResult` includes: `payment_id`, `quote_id`, `status`, `visa_token_ref: str | None`, `settled_at: str | None`

- [ ] **TASK-03** Create `errors.py` — complete 14-class hierarchy
  - Base: `PravaError(Exception)` with `status_code: int | None`
  - Infrastructure: `NetworkError`, `CircuitOpenError`, `AuthError`
  - Prava API: `QuoteExpiredError`, `InsufficientFundsError`, `RefundNotAllowedError`
  - Security: `GoalHijackError`, `RateLimitError`, `PriceManipulationError`, `UnauthorizedRefundError`, `LowTrustError`
  - Validation: `ValidationError`, `AmountValidationError`, `CurrencyValidationError`, `AgentIdValidationError`

---

## Wave 2 — Security infrastructure

- [ ] **TASK-04** Create `security.py`
  - `SecretManager`: wraps `SecretStr`, `get_auth_header()` returns Bearer string, warns on double-access, `reset_access_count()`
  - `ScrubFilter(logging.Filter)`: 8 regex patterns covering PANs, pay/tok/ref/q IDs, Bearer tokens, cvv/card_number JSON keys; `filter()` scrubs `record.msg` and all `record.args`
  - `AuditLogger`: 15 typed methods (see design doc); JSONL format; `ScrubFilter` attached to its handler
  - `CircuitBreaker`: CLOSED/OPEN/HALF_OPEN state machine; `failure_threshold=5`, `cooldown_seconds=30.0`; `is_open()`, `record_success()`, `record_failure()`

- [ ] **TASK-05** Create `validation.py`
  - `validate_amount()`: NaN, Inf, ≤0, >MAX_TRANSACTION_AMOUNT, >2 decimal places
  - `validate_currency()`: allowlist check against `ALLOWED_CURRENCIES` frozenset
  - `validate_agent_id()`: empty check, length ≤128, regex `^[a-zA-Z0-9\-_]+$`
  - `validate_item()`: strips control characters via `isprintable()`, truncates to 256
  - `validate_quote_not_expired()`: parses ISO 8601, compares to `datetime.now(UTC)`; handles tz-naive timestamps
  - `validate_amount_match()`: `abs(response - quoted) > 0.01` → `PriceManipulationError`

---

## Wave 3 — HTTP client with resilience

- [ ] **TASK-06** Create `client.py` — `PravaClient`
  - `__init__`: accepts `SecretManager`, selects base URL from `PRAVA_URLS`, reads timeout/retries from env, instantiates `CircuitBreaker` and `AuditLogger`; asserts `verify_tls=True` hardcoded
  - `_auth_headers()`: calls `secret_mgr.get_auth_header()`, calls `reset_access_count()` after, returns headers dict with static headers merged
  - `post()`: generates `uuid.uuid4()` as `Idempotency-Key`, merges into headers, delegates to `_request()`
  - `get()`: delegates to `_request()` with no idempotency key
  - `_request()`: circuit breaker check first (raise `CircuitOpenError` if open); retry loop with exponential backoff + jitter; 429 handling (read `Retry-After`, sleep, continue without consuming attempt); 401 → `AuthError` no retry; 422 → `_map_422()` no retry; on `TimeoutException`/`ConnectError` → log retry, sleep, continue; after max retries → `NetworkError`; on success → `circuit.record_success()`, return `resp.json()`
  - `_map_422()`: maps `error_code` string to typed exception via `ERROR_MAP` dict

---

## Wave 4 — Plugin class

- [ ] **TASK-07** Create `plugin.py` — `PravaPaymentsPlugin`
  - `__init__`: reads env var, wraps in `SecretManager`, creates `PravaClient`, initializes `_quotes`, `_payments` (stores tuple of result + buyer string), `_pay_counts` (`defaultdict(int)`)
  - `quote()`: validate all inputs → `validate_item()` → audit → POST → build `Quote` → cache → audit → return
  - `pay()`: validate inputs → rate limit check → trust gate (optional, audit both outcomes) → ownership/goal hijack check (both buyer and seller) → local TTL check → audit → POST → price manipulation check → build result → cache with buyer → increment count → audit → return
  - `verify()`: validate `payment_id` → audit → GET → return `PaymentStatus`
  - `refund()`: validate `payment_id` → lookup cache → ownership check (ASI03) → status check → audit → POST → return `RefundResult`
  - Verify: `nest plugins list` shows `payments: prava ✓`

---

## Wave 5 — Unit tests (zero network)

- [ ] **TASK-08** Create `tests/fixtures/prava_responses.py`
  - Dicts for: `QUOTE_RESPONSE`, `PAY_RESPONSE_SETTLED`, `VERIFY_RESPONSE_SETTLED`, `REFUND_RESPONSE`
  - Error responses: `INSUFFICIENT_FUNDS_422`, `QUOTE_EXPIRED_422`, `REFUND_NOT_ALLOWED_422`, `AUTH_401`
  - All responses contain realistic Prava-format fields

- [ ] **TASK-09** Create `tests/test_validation.py`
  - `test_amount_negative`, `test_amount_zero`, `test_amount_over_max`, `test_amount_nan`, `test_amount_inf`, `test_amount_too_many_decimals`, `test_amount_valid`
  - `test_currency_invalid`, `test_currency_valid_all_allowed`
  - `test_agent_id_empty`, `test_agent_id_too_long`, `test_agent_id_invalid_chars`, `test_agent_id_path_traversal_attempt`, `test_agent_id_valid`
  - `test_item_strips_control_chars`, `test_item_truncates`
  - `test_quote_not_expired`, `test_quote_expired`
  - `test_amount_match_exact`, `test_amount_match_within_tolerance`, `test_amount_match_manipulation`

- [ ] **TASK-10** Create `tests/test_security.py`
  - `test_scrub_filter_redacts_payment_id`, `test_scrub_filter_redacts_pan`, `test_scrub_filter_redacts_bearer`, `test_scrub_filter_redacts_tok`, `test_scrub_filter_cleans_args`
  - `test_secret_manager_warns_on_double_access`
  - `test_circuit_breaker_opens_after_threshold`, `test_circuit_breaker_half_open_after_cooldown`, `test_circuit_breaker_closes_on_success`
  - `test_audit_logger_no_chd_in_output` — captures log output, asserts no patterns matching PANs, full IDs, or Bearer tokens

- [ ] **TASK-11** Create `tests/test_client.py`
  - `test_post_includes_idempotency_key`, `test_get_no_idempotency_key`
  - `test_retry_on_timeout`, `test_retry_with_jitter`, `test_max_retries_raises_network_error`
  - `test_429_reads_retry_after_and_retries`, `test_401_raises_auth_error_no_retry`
  - `test_422_maps_insufficient_funds`, `test_422_maps_quote_expired`, `test_422_maps_refund_not_allowed`
  - `test_circuit_open_raises_immediately`, `test_circuit_records_failure_on_timeout`
  - `test_tls_verify_always_true` — asserts `verify=True` in every `httpx.AsyncClient` call

- [ ] **TASK-12** Create `tests/test_plugin.py`
  - Happy paths: `test_quote_success`, `test_pay_success`, `test_verify_success`, `test_refund_success`
  - Validation: `test_pay_invalid_amount`, `test_pay_invalid_currency`, `test_pay_invalid_agent_id`
  - Security: `test_pay_trust_gate_rejects_low_score`, `test_pay_trust_gate_passes_high_score`, `test_pay_goal_hijack_buyer_mismatch`, `test_pay_goal_hijack_seller_mismatch`, `test_pay_price_manipulation_detected`, `test_pay_rate_limit_exceeded`, `test_pay_quote_expired_local`, `test_refund_unauthorized_buyer`, `test_refund_not_settled`
  - Error propagation: `test_pay_insufficient_funds`, `test_pay_quote_expired_from_prava`

---

## Wave 6 — Scenario + integration

- [ ] **TASK-13** Create `scenarios/prava_commerce.yaml`
  - Tier 1, `seed: 2026`, 3 buyers + 4 sellers, 5 rounds, `layers: payments: prava`
  - `failures.custom` block with 8 injection scenarios: success, insufficient funds, quote expired, network timeout→retry, refund, trust rejection, price manipulation attempt, goal hijack attempt
  - All security events should appear in `audit.jsonl` alongside the NANDA trace

- [ ] **TASK-14** Create `tests/test_integration.py`
  - Full lifecycle: `quote → pay → verify → refund`; `@pytest.mark.integration`, `skipif` guard
  - Assertions: each step returns correct types; `payment_id` is non-empty; `status` is in valid set
  - Audit log produced and contains no CHD

- [ ] **TASK-15** Create `.github/workflows/ci.yml`
  - Gates in order: `mypy --strict` → `ruff check` → `pytest` with `--cov-fail-under=90` → integration (conditional on secret)

---

## Wave 7 — Documentation + final verification

- [ ] **TASK-16** Complete `README.md`
  - Install, Configure (env vars table), Use in a scenario (YAML snippet), Methods table, Failure handling table (14 error types), Security section (standards applied, PCI controls, OWASP mitigations), Scenario, Tests, Production gaps

- [ ] **TASK-17** Final checklist — all must pass before PR
  - `mypy --strict src/nest_plugin_prava/` → zero errors
  - `ruff check src/ tests/` → zero warnings
  - `nest doctor` → all checks pass
  - `nest plugins list` → `payments: prava ✓`
  - `pytest tests/ -k "not integration" --cov-fail-under=90` → passes
  - `nest run scenarios/prava_commerce.yaml` → completes, trace written
  - `nest inspect traces/prava_commerce.jsonl` → `deal_rate > 0`, security events present
  - `nest report traces/prava_commerce.jsonl -o report.html` → valid HTML
  - `.env` in `.gitignore`, no secrets in any committed file
  - Branch: `hackathon/<handle>-prava`, PR title: `feat(payments): Prava adapter — PCI DSS v4.0.1 + OWASP Agentic 2026 compliant`
