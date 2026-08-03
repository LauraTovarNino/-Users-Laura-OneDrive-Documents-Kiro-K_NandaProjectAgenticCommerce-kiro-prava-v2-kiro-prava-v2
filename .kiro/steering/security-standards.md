# Security Standards — always loaded for all .py files

## PCI DSS v4.0.1 controls implemented in this plugin

### REQ-3: Protect stored account data
- No cardholder data (CHD) is stored anywhere in this plugin — by design
- `visa_token_ref` from Prava is a network token reference, NOT a PAN — it may be logged with scrubbing
- Quote cache (`_quotes`) stores only amount, currency, item description, agent IDs — no CHD
- Payment cache (`_payments`) stores only `payment_id`, `status`, timestamps — no CHD
- Any field named `pan`, `card_number`, `cvv`, `expiry`, `track_data` must trigger an immediate `PravaError` and be scrubbed before logging

### REQ-4: Protect cardholder data with strong cryptography during transmission
- All Prava API calls use HTTPS with TLS 1.2+ enforced via `httpx` (default)
- `verify=True` is hardcoded — never overridable via config
- Certificate pinning is documented as a production gap (not feasible in sandbox)

### REQ-6: Develop and maintain secure systems and software
- Input validation on ALL fields before they reach Prava (see `validation.py`)
- Amount must be positive, ≤ configurable `MAX_TRANSACTION_AMOUNT` (default $10,000)
- Currency must be in `ALLOWED_CURRENCIES` allowlist
- Agent IDs are sanitized — no path traversal characters, length-bounded
- Quote amount at `pay()` must match quote amount within $0.01 tolerance — else `PriceManipulationError`
- Dependencies pinned with hashes in `pyproject.toml`

### REQ-7: Restrict access to system components and cardholder data by business need to know
- `PRAVA_API_KEY` is only accessible inside `client.py` — never passed through `plugin.py`
- `SecretStr` wrapper prevents accidental logging of the key value
- Trust gate enforces role-based access: sellers with score < 0.4 cannot receive payments

### REQ-8: Identify users and authenticate access to system components
- Every request carries `Authorization: Bearer {key}` — no anonymous calls
- `AuthError` on 401 triggers immediate circuit break — no retry (prevents key enumeration)
- API key length and format validated on `PravaClient.__init__()` — rejects obviously invalid keys

### REQ-10: Log and monitor all access to system components and cardholder data
- `AuditLogger` in `security.py` writes structured JSON logs for every operation:
  - `quote_requested`, `quote_received`, `pay_initiated`, `pay_result`, `verify_called`, `refund_initiated`, `refund_result`
  - `trust_check_passed`, `trust_check_failed`, `price_manipulation_detected`
  - `retry_attempt`, `network_error`, `auth_error`
- Log entries include: `timestamp` (ISO 8601 UTC), `operation`, `agent_pair` (buyer+seller IDs), `amount`, `currency`, `payment_id_prefix` (first 8 chars only), `status`, `error_type`
- Log entries NEVER include: full payment IDs, API keys, token references, card data
- `ScrubFilter` is attached to all log handlers — scrubs known sensitive patterns via regex before write

### REQ-11: Test security of systems and networks regularly
- Unit test suite covers all error paths including adversarial inputs
- `test_security.py` includes: injection attempts in agent IDs, oversized amounts, invalid currencies, price manipulation scenarios, expired quote detection

### REQ-12: Support information security with organizational policies
- `SECURITY.md` documents vulnerability reporting policy
- All secrets loaded from environment — no hardcoded values, ever

---

## OWASP Top 10 for Agentic Applications 2026 — mitigations

### ASI01 — Goal Hijack
Risk: a malicious agent or injected instruction redirects the plugin to pay a different seller.
Mitigation: `pay()` validates that `seller` in the call matches `seller` in the cached quote. Any mismatch raises `GoalHijackError`. The quote cache key is the `quote_id` returned by Prava — not controllable by agents.

### ASI02 — Tool Misuse / Excessive Tool Use
Risk: agents call `pay()` repeatedly to drain funds or flood Prava.
Mitigation: per-buyer rate limiter in `plugin.py` — max 10 `pay()` calls per buyer per simulation run. Exceeding raises `RateLimitError`. Configurable via `PRAVA_MAX_PAYS_PER_BUYER`.

### ASI03 — Privilege Escalation / Privilege Abuse
Risk: a buyer agent attempts to call `refund()` on a payment they didn't initiate.
Mitigation: `refund()` validates that `payment_id` is in `self._payments` AND that the buyer requesting the refund matches the buyer on the original `PaymentResult`. Else `UnauthorizedRefundError`.

### ASI04 — Agentic Supply Chain (MCP server spoofing)
Risk: a fake Prava endpoint intercepts calls.
Mitigation: base URLs are hardcoded constants in `client.py` — not configurable at runtime. TLS verification enforced. `X-Nanda-Client` header sent for server-side request tracing.

### ASI07 — Insecure Inter-Agent Communication
Risk: a malicious agent spoofs a `quote_id` from another agent's session.
Mitigation: `quote_id` values from Prava are UUIDs with high entropy — not guessable. Plugin validates quote ownership (buyer must match) before executing `pay()`.

### ASI08 — Cascading Failures
Risk: Prava downtime causes all agents to fail simultaneously, crashing the simulation.
Mitigation: exponential backoff with jitter + circuit breaker pattern. After 5 consecutive `NetworkError`s from the same `PravaClient` instance, the client enters OPEN state and fast-fails for 30 seconds before retrying (HALF-OPEN). This prevents thundering herd against a recovering Prava instance.

---

## `security.py` — what must be implemented

### `SecretManager`
Wraps `SecretStr`. Single point of access for the API key. Logs a warning if key is accessed more than once per request (indicates a leak).

### `ScrubFilter` (logging.Filter subclass)
Attached to all log handlers. Redacts:
- Strings matching Prava payment ID pattern: `pay_[a-zA-Z0-9]+` → `pay_[REDACTED]`
- Strings matching Visa token pattern: `tok_[a-zA-Z0-9]+` → `tok_[REDACTED]`
- Any 13–19 digit sequence (potential PAN): → `[PAN-REDACTED]`
- Strings matching `Bearer [a-zA-Z0-9\-_\.]+` → `Bearer [KEY-REDACTED]`

### `AuditLogger`
Structured JSON logger. Every entry is a valid JSON object on a single line (JSONL format). Fields: `ts`, `op`, `buyer`, `seller`, `amount`, `currency`, `pid` (first 8 chars), `status`, `err`.

### `CircuitBreaker`
States: CLOSED (normal) → OPEN (fast-fail) → HALF-OPEN (probe).
Thresholds: 5 consecutive failures → OPEN. 30s cooldown → HALF-OPEN. 1 success → CLOSED.

---

## `validation.py` — what must be implemented

```python
MAX_TRANSACTION_AMOUNT = 10_000.00
ALLOWED_CURRENCIES = {"USD", "EUR", "GBP", "COP", "MXN", "BRL"}
MAX_AGENT_ID_LENGTH = 128
AGENT_ID_PATTERN = re.compile(r'^[a-zA-Z0-9\-_]+$')
MAX_ITEM_DESCRIPTION_LENGTH = 256

def validate_amount(amount: float) -> None:
    # Raises AmountValidationError if: negative, zero, > MAX, NaN, Inf, > 2 decimal places

def validate_currency(currency: str) -> None:
    # Raises CurrencyValidationError if not in ALLOWED_CURRENCIES

def validate_agent_id(agent_id: str) -> None:
    # Raises AgentIdValidationError if: too long, invalid chars, empty

def validate_quote_not_expired(quote: Quote) -> None:
    # Raises QuoteExpiredError if current UTC time > quote.expires_at

def validate_amount_match(quote: Quote, pay_response: dict) -> None:
    # Raises PriceManipulationError if abs(pay_response["amount"] - quote.amount) > 0.01
```
