# Requirements — nest-payments-prava (v2 · PCI DSS v4.0.1 + OWASP Agentic 2026)

## REQ-01 — Quote with input validation

**As a** buyer agent,
**I want to** request a validated price quote,
**so that** only well-formed, in-scope transactions reach Prava.

**Acceptance criteria:**
- `quote()` validates `amount` (positive, ≤ $10,000, ≤ 2 decimal places, not NaN/Inf) before calling Prava
- `quote()` validates `currency` against `ALLOWED_CURRENCIES` allowlist
- `quote()` validates `buyer` and `seller` AgentIds (alphanumeric + hyphen/underscore, ≤ 128 chars)
- `quote()` validates `item` description (≤ 256 chars, stripped of control characters)
- Any validation failure raises a typed `ValidationError` subclass — no Prava call is made
- On success, returns a `Quote` with `quote_id`, `expires_at`, cached in `_quotes`
- POST includes `Idempotency-Key: uuid4` and `X-Nanda-Client` headers
- `AuditLogger` writes `quote_requested` and `quote_received` events (no CHD in log)

---

## REQ-02 — Pay with trust gate, ownership check, and price validation

**As a** buyer agent,
**I want to** execute a payment with multiple security layers,
**so that** the transaction cannot be hijacked, inflated, or executed by an unauthorized agent.

**Acceptance criteria:**
- `pay()` validates all inputs before any other logic
- `pay()` checks `trust_plugin.score(seller) ≥ 0.4` when `trust_plugin` is provided — raises `LowTrustError` if below threshold; logs `trust_check_failed`
- `pay()` validates that `buyer` in the call matches `buyer` on the cached quote — raises `GoalHijackError` on mismatch (ASI01 mitigation)
- `pay()` validates that `seller` in the call matches `seller` on the cached quote — raises `GoalHijackError` on mismatch
- `pay()` validates quote is not expired locally (using `validate_quote_not_expired`) before calling Prava
- After Prava responds, `pay()` validates that `response["amount"]` matches `quote.amount` within $0.01 — raises `PriceManipulationError` on mismatch (ASI02 + REQ-6 mitigation)
- Per-buyer rate limiter: raises `RateLimitError` if a single buyer exceeds `PRAVA_MAX_PAYS_PER_BUYER` (default: 10) pay attempts in the session
- Returns `PaymentResult`; caches result keyed by `payment_id` AND `buyer` for refund authorization
- POST includes `Idempotency-Key: uuid4`
- `AuditLogger` writes `pay_initiated` and `pay_result` events; on failure logs `error_type` (no CHD)

---

## REQ-03 — Verify (idempotent, no side effects)

**As a** buyer or seller agent,
**I want to** check payment status safely,
**so that** polling does not trigger unintended actions.

**Acceptance criteria:**
- `verify()` validates `payment_id` format before calling Prava
- Returns `PaymentStatus` with `status` ∈ {"pending", "settled", "failed", "refunded"}
- GET is retried on network errors (same backoff as POST) — no idempotency key needed
- `AuditLogger` writes `verify_called` with `pid` (first 8 chars only)

---

## REQ-04 — Refund with ownership enforcement

**As a** buyer agent,
**I want to** reverse only my own settled payments,
**so that** no agent can refund a transaction they did not initiate.

**Acceptance criteria:**
- `refund()` validates that `payment_id` exists in `_payments` — else `ValueError`
- `refund()` validates that the calling `buyer` matches the buyer on the cached `PaymentResult` — else `UnauthorizedRefundError` (ASI03 mitigation)
- `refund()` validates that payment status is "settled" before calling Prava — else `RefundNotAllowedError`
- Returns `RefundResult`; POST includes `Idempotency-Key: uuid4`
- `AuditLogger` writes `refund_initiated` and `refund_result`

---

## REQ-05 — Network resilience with circuit breaker

**As a** NANDA Town scenario designer,
**I want** the plugin to handle Prava outages without cascading failures across all agents,
**so that** one network failure doesn't abort the entire simulation.

**Acceptance criteria:**
- Retry on `httpx.TimeoutException` and `httpx.ConnectError` only — never on 4xx
- Backoff with jitter: `wait = (2 ** attempt) + random.uniform(0, 0.5)` seconds — prevents thundering herd
- Max retries: 3 attempts. After 3 failures, raises `NetworkError` with original exception as `__cause__`
- **Circuit breaker**: after 5 consecutive `NetworkError`s, client enters OPEN state (fast-fail, raises `CircuitOpenError` immediately)
- After 30s cooldown, circuit enters HALF-OPEN (allows 1 probe request)
- Successful probe → CLOSED; failed probe → OPEN again
- **429 handling**: on `HTTP 429`, reads `Retry-After` header (or defaults to 60s), waits, then retries once — does not count against the 3-attempt retry budget
- 401 → `AuthError` immediately (no retry, no circuit breaker increment)
- 422 → maps to typed error immediately (no retry)
- `AuditLogger` writes `retry_attempt`, `circuit_open`, `circuit_half_open`, `circuit_closed` events

---

## REQ-06 — Secret management and zero-CHD logging

**As a** security reviewer,
**I want** all secrets handled with zero-exposure patterns,
**so that** the API key and payment tokens never appear in logs, traces, or error messages.

**Acceptance criteria:**
- `PRAVA_API_KEY` is read from env var and wrapped in `SecretStr` on `PravaClient.__init__()`
- `.get_secret_value()` is called ONLY once per request, inside `_build_auth_header()`, immediately before use — never stored in a local variable that persists
- `ScrubFilter` is attached to all logging handlers in `security.py` — scrubs PANs, token refs, bearer tokens, full payment IDs from all log output
- `AuditLogger` uses JSONL format; every field is explicitly named — no `**kwargs` that could accidentally include CHD
- Exception messages are scrubbed: no raw Prava response bodies in exception `__str__()` unless explicitly sanitized
- TLS `verify=True` is hardcoded — `verify=False` is a compile-time error (asserted in `__init__`)
- `SECURITY.md` documents the production gap: certificate pinning requires an HSM or trust store not available in sandbox

---

## REQ-07 — Plug-and-play installation

**As a** future NANDA Town builder,
**I want** Prava payments in any scenario with a single YAML line and one env var,
**so that** adoption has zero friction.

**Acceptance criteria:**
- `pip install packages/nest-plugin-prava` completes without error
- `nest plugins list` shows `payments: prava ✓`
- Only required config: `PRAVA_API_KEY` env var
- `PRAVA_ENV` defaults to `"sandbox"` — zero config for sandbox testing
- Switching a scenario requires only `layers: payments: prava` in YAML

---

## REQ-08 — Showcase scenario (all failure modes + security scenarios)

**As a** hackathon judge,
**I want to** run one command and see all security and resilience features exercised,
**so that** I can evaluate correctness, security, and production-readiness together.

**Acceptance criteria:**
- `prava_commerce.yaml` runs to completion with `nest run scenarios/prava_commerce.yaml`
- Simulation demonstrates: successful payment, insufficient funds, quote expiry, network retry with backoff, refund, trust gate rejection, price manipulation detection, goal hijack attempt detection
- `nest report` generates an HTML report with deal_rate > 0 and an event log showing security events
- All security events appear in `audit.jsonl` alongside the NANDA trace

---

## REQ-09 — Test coverage ≥ 90% including adversarial paths

**As a** developer reviewing the PR,
**I want** comprehensive tests covering both happy paths and adversarial inputs,
**so that** security regressions are caught in CI before they reach the sandbox.

**Acceptance criteria:**
- `pytest --cov=nest_plugin_prava --cov-report=term-missing` reports ≥ 90% line coverage
- `test_plugin.py`: happy paths for all 4 operations
- `test_client.py`: retry logic, circuit breaker state machine, 429 handling, AuthError fast-fail, ScrubFilter
- `test_security.py`: injection in agent IDs, oversized amounts, invalid currencies, price manipulation, goal hijack, unauthorized refund, expired quote local detection, rate limit
- `test_validation.py`: all edge cases for each validator
- `test_integration.py`: full lifecycle against Prava Sandbox (skipped without key)
- `pytest tests/test_plugin.py tests/test_client.py tests/test_security.py tests/test_validation.py` passes in CI with zero network calls
- CI workflow uses `mypy --strict` and `ruff check` as required gates
