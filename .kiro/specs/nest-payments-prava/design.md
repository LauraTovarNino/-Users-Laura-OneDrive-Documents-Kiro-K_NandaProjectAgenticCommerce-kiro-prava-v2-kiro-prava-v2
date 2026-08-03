# Design — nest-payments-prava (v2 · Security-First)

## Architecture: defense in depth

Five concentric security layers wrap every payment operation:

```
Agent call
    │
    ▼
┌─────────────────────────────────────────────────────────┐
│  LAYER 1: Input Validation (validation.py)              │
│  Amount · Currency · AgentId · Item · Quote TTL         │
└──────────────────────┬──────────────────────────────────┘
                       │ validated inputs only
                       ▼
┌─────────────────────────────────────────────────────────┐
│  LAYER 2: Business Security (plugin.py)                 │
│  Trust gate · Ownership check · Rate limiter            │
│  Goal hijack detection · Price manipulation guard       │
└──────────────────────┬──────────────────────────────────┘
                       │ authorized, validated request
                       ▼
┌─────────────────────────────────────────────────────────┐
│  LAYER 3: Resilience (client.py)                        │
│  Retry + jitter · Circuit breaker · 429 handling        │
│  Idempotency keys · TLS enforced                        │
└──────────────────────┬──────────────────────────────────┘
                       │ HTTPS + Bearer token (SecretStr)
                       ▼
┌─────────────────────────────────────────────────────────┐
│  Prava Sandbox API                                       │
│  sandbox.prava.space/api/v1                             │
└──────────────────────┬──────────────────────────────────┘
                       │ response
                       ▼
┌─────────────────────────────────────────────────────────┐
│  LAYER 4: Response Validation (plugin.py)               │
│  Price match · Status allowlist · Schema check          │
└──────────────────────┬──────────────────────────────────┘
                       │ clean result
                       ▼
┌─────────────────────────────────────────────────────────┐
│  LAYER 5: Audit + Scrubbing (security.py)               │
│  ScrubFilter · AuditLogger · Zero-CHD JSONL             │
└─────────────────────────────────────────────────────────┘
```

---

## `security.py` — full implementation spec

### `SecretManager`

```python
from pydantic import SecretStr
import logging

class SecretManager:
    """Single point of access for the Prava API key.
    Wraps SecretStr to prevent accidental str() exposure.
    Warns if get_secret_value() is called more than once per request lifecycle.
    """
    def __init__(self, raw_key: str) -> None:
        if not raw_key or len(raw_key) < 16:
            raise ValueError("PRAVA_API_KEY appears invalid (too short)")
        self._secret = SecretStr(raw_key)
        self._access_count: int = 0

    def get_auth_header(self) -> str:
        """Returns 'Bearer <key>'. Only call once per HTTP request."""
        self._access_count += 1
        if self._access_count > 1:
            logging.getLogger("prava.security").warning(
                "SecretManager accessed %d times — check for key leakage",
                self._access_count,
            )
        return f"Bearer {self._secret.get_secret_value()}"

    def reset_access_count(self) -> None:
        """Call at end of each request lifecycle."""
        self._access_count = 0
```

### `ScrubFilter`

```python
import logging, re
from typing import ClassVar

class ScrubFilter(logging.Filter):
    """Attaches to all log handlers. Scrubs sensitive patterns before write."""

    PATTERNS: ClassVar[list[tuple[re.Pattern[str], str]]] = [
        (re.compile(r'pay_[a-zA-Z0-9]{8,}'), 'pay_[REDACTED]'),
        (re.compile(r'tok_[a-zA-Z0-9]{8,}'), 'tok_[REDACTED]'),
        (re.compile(r'ref_[a-zA-Z0-9]{8,}'), 'ref_[REDACTED]'),
        (re.compile(r'q_[a-zA-Z0-9]{8,}'), 'q_[REDACTED]'),
        (re.compile(r'\b\d{13,19}\b'), '[PAN-REDACTED]'),
        (re.compile(r'Bearer [a-zA-Z0-9\-_\.]{8,}'), 'Bearer [KEY-REDACTED]'),
        (re.compile(r'"cvv"\s*:\s*"\d{3,4}"'), '"cvv": "[REDACTED]"'),
        (re.compile(r'"card_number"\s*:\s*"[\d\s\-]+"'), '"card_number": "[REDACTED]"'),
    ]

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self._scrub(str(record.msg))
        record.args = tuple(self._scrub(str(a)) for a in (record.args or ()))
        return True

    def _scrub(self, text: str) -> str:
        for pattern, replacement in self.PATTERNS:
            text = pattern.sub(replacement, text)
        return text
```

### `AuditLogger`

```python
import json, logging
from datetime import datetime, timezone

class AuditLogger:
    """Writes structured JSONL audit events. Zero CHD in any field."""

    def __init__(self) -> None:
        self._log = logging.getLogger("prava.audit")

    def _emit(self, op: str, **fields: object) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "op": op,
            **{k: v for k, v in fields.items() if v is not None},
        }
        self._log.info(json.dumps(entry))

    def quote_requested(self, buyer: str, seller: str, amount: float, currency: str) -> None:
        self._emit("quote_requested", buyer=buyer, seller=seller, amount=amount, currency=currency)

    def quote_received(self, quote_id_prefix: str, expires_at: str) -> None:
        self._emit("quote_received", pid=quote_id_prefix, expires_at=expires_at)

    def trust_check_failed(self, seller: str, score: float) -> None:
        self._emit("trust_check_failed", seller=seller, score=score)

    def trust_check_passed(self, seller: str, score: float) -> None:
        self._emit("trust_check_passed", seller=seller, score=score)

    def goal_hijack_detected(self, expected_buyer: str, actual_buyer: str) -> None:
        self._emit("goal_hijack_detected", expected=expected_buyer[:8], actual=actual_buyer[:8])

    def price_manipulation_detected(self, quoted: float, charged: float) -> None:
        self._emit("price_manipulation_detected", quoted=quoted, charged=charged)

    def pay_initiated(self, buyer: str, seller: str, amount: float, currency: str) -> None:
        self._emit("pay_initiated", buyer=buyer, seller=seller, amount=amount, currency=currency)

    def pay_result(self, pid_prefix: str, status: str) -> None:
        self._emit("pay_result", pid=pid_prefix, status=status)

    def verify_called(self, pid_prefix: str) -> None:
        self._emit("verify_called", pid=pid_prefix)

    def refund_initiated(self, pid_prefix: str, reason: str) -> None:
        self._emit("refund_initiated", pid=pid_prefix, reason=reason[:64])

    def refund_result(self, pid_prefix: str, status: str) -> None:
        self._emit("refund_result", pid=pid_prefix, status=status)

    def retry_attempt(self, attempt: int, path: str, error: str) -> None:
        self._emit("retry_attempt", attempt=attempt, path=path, error=error[:128])

    def circuit_state_change(self, old_state: str, new_state: str) -> None:
        self._emit("circuit_state_change", from_state=old_state, to_state=new_state)

    def rate_limit_exceeded(self, buyer: str) -> None:
        self._emit("rate_limit_exceeded", buyer=buyer)

    def unauthorized_refund_attempt(self, pid_prefix: str, caller: str) -> None:
        self._emit("unauthorized_refund_attempt", pid=pid_prefix, caller=caller[:8])
```

### `CircuitBreaker`

```python
import asyncio
from dataclasses import dataclass, field
from enum import Enum

class CircuitState(Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"

@dataclass
class CircuitBreaker:
    failure_threshold: int = 5
    cooldown_seconds: float = 30.0
    _state: CircuitState = field(default=CircuitState.CLOSED, init=False)
    _failure_count: int = field(default=0, init=False)
    _last_failure_time: float = field(default=0.0, init=False)

    def is_open(self) -> bool:
        if self._state == CircuitState.OPEN:
            if asyncio.get_event_loop().time() - self._last_failure_time > self.cooldown_seconds:
                self._state = CircuitState.HALF_OPEN
                return False
            return True
        return False

    def record_success(self) -> None:
        self._failure_count = 0
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        self._failure_count += 1
        self._last_failure_time = asyncio.get_event_loop().time()
        if self._failure_count >= self.failure_threshold:
            self._state = CircuitState.OPEN
```

---

## `validation.py` — full implementation spec

```python
import math, re
from .errors import (
    AmountValidationError, CurrencyValidationError,
    AgentIdValidationError, QuoteExpiredError, PriceManipulationError,
)
from .models import Quote
from datetime import datetime, timezone

MAX_TRANSACTION_AMOUNT: float = 10_000.00
ALLOWED_CURRENCIES: frozenset[str] = frozenset({"USD", "EUR", "GBP", "COP", "MXN", "BRL"})
MAX_AGENT_ID_LENGTH: int = 128
AGENT_ID_PATTERN: re.Pattern[str] = re.compile(r'^[a-zA-Z0-9\-_]+$')
MAX_ITEM_LENGTH: int = 256
AMOUNT_TOLERANCE: float = 0.01

def validate_amount(amount: float) -> None:
    if math.isnan(amount) or math.isinf(amount):
        raise AmountValidationError("Amount must be a finite number")
    if amount <= 0:
        raise AmountValidationError(f"Amount must be positive, got {amount}")
    if amount > MAX_TRANSACTION_AMOUNT:
        raise AmountValidationError(f"Amount {amount} exceeds maximum {MAX_TRANSACTION_AMOUNT}")
    if round(amount, 2) != amount:
        raise AmountValidationError("Amount must have at most 2 decimal places")

def validate_currency(currency: str) -> None:
    if currency not in ALLOWED_CURRENCIES:
        raise CurrencyValidationError(f"Currency '{currency}' not in allowlist")

def validate_agent_id(agent_id: str, field_name: str = "agent_id") -> None:
    if not agent_id:
        raise AgentIdValidationError(f"{field_name} cannot be empty")
    if len(agent_id) > MAX_AGENT_ID_LENGTH:
        raise AgentIdValidationError(f"{field_name} too long ({len(agent_id)} > {MAX_AGENT_ID_LENGTH})")
    if not AGENT_ID_PATTERN.match(agent_id):
        raise AgentIdValidationError(f"{field_name} contains invalid characters")

def validate_item(item: str) -> str:
    """Strips control characters, truncates to MAX_ITEM_LENGTH. Returns cleaned string."""
    cleaned = ''.join(c for c in item if c.isprintable())
    return cleaned[:MAX_ITEM_LENGTH]

def validate_quote_not_expired(quote: Quote) -> None:
    expires = datetime.fromisoformat(quote.expires_at)
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) >= expires:
        raise QuoteExpiredError(f"Quote expired at {quote.expires_at}")

def validate_amount_match(quote: Quote, response_amount: float) -> None:
    if abs(response_amount - quote.amount) > AMOUNT_TOLERANCE:
        raise PriceManipulationError(
            f"Price mismatch: quoted {quote.amount} but Prava returned {response_amount}"
        )
```

---

## `client.py` — full implementation spec

```python
import asyncio, random, uuid
import httpx
from .security import SecretManager, AuditLogger, CircuitBreaker
from .errors import (
    AuthError, PravaError, NetworkError, CircuitOpenError
)

PRAVA_URLS = {
    "sandbox":    "https://sandbox.prava.space/api/v1",
    "production": "https://api.prava.space/api/v1",
}

ERROR_MAP = {
    "insufficient_funds":  "InsufficientFundsError",
    "quote_expired":       "QuoteExpiredError",
    "refund_not_allowed":  "RefundNotAllowedError",
}

class PravaClient:
    def __init__(self, secret_mgr: SecretManager, env: str = "sandbox") -> None:
        assert env in PRAVA_URLS, f"Unknown env: {env}"
        self._base = PRAVA_URLS[env]
        self._secret = secret_mgr
        self._timeout  = float(os.environ.get("PRAVA_TIMEOUT_SEC", "10"))
        self._retries  = int(os.environ.get("PRAVA_MAX_RETRIES", "3"))
        self._circuit  = CircuitBreaker()
        self._audit    = AuditLogger()
        self._static_headers = {
            "Content-Type":   "application/json",
            "X-Nanda-Client": "nest-payments-prava/1.0",
        }
        # TLS verification hardcoded — never configurable
        self._verify_tls: bool = True

    def _auth_headers(self) -> dict[str, str]:
        h = dict(self._static_headers)
        h["Authorization"] = self._secret.get_auth_header()
        self._secret.reset_access_count()
        return h

    async def post(self, path: str, body: dict) -> dict:
        headers = self._auth_headers()
        headers["Idempotency-Key"] = str(uuid.uuid4())
        return await self._request("POST", path, headers=headers, json=body)

    async def get(self, path: str) -> dict:
        return await self._request("GET", path, headers=self._auth_headers())

    async def _request(self, method: str, path: str, **kwargs) -> dict:
        if self._circuit.is_open():
            raise CircuitOpenError("Prava circuit is OPEN — fast failing")

        url = f"{self._base}{path}"
        last_exc: Exception | None = None

        for attempt in range(self._retries):
            try:
                async with httpx.AsyncClient(
                    timeout=self._timeout,
                    verify=self._verify_tls,
                ) as client:
                    resp = await client.request(method, url, **kwargs)

                # 429 — rate limited by Prava
                if resp.status_code == 429:
                    retry_after = int(resp.headers.get("Retry-After", "60"))
                    await asyncio.sleep(retry_after)
                    continue  # retry once, doesn't count against attempt budget

                # 401 — auth failure, fast-fail, no retry
                if resp.status_code == 401:
                    raise AuthError("Invalid or expired Prava API key", 401)

                # 422 — business logic error, map to typed exception
                if resp.status_code == 422:
                    data = resp.json()
                    error_code = data.get("error", "unknown")
                    raise self._map_422(error_code, data.get("message", ""))

                resp.raise_for_status()
                self._circuit.record_success()
                return resp.json()

            except (httpx.TimeoutException, httpx.ConnectError) as exc:
                last_exc = exc
                self._circuit.record_failure()
                self._audit.retry_attempt(attempt + 1, path, type(exc).__name__)
                jitter = random.uniform(0, 0.5)
                await asyncio.sleep((2 ** attempt) + jitter)

        raise NetworkError(
            f"Prava unreachable after {self._retries} attempts on {path}"
        ) from last_exc

    def _map_422(self, error_code: str, message: str) -> PravaError:
        from . import errors  # local import avoids circular
        cls_name = ERROR_MAP.get(error_code)
        if cls_name:
            return getattr(errors, cls_name)(message)
        return PravaError(f"Prava error: {error_code}", 422)
```

---

## `plugin.py` — full implementation spec

```python
from collections import defaultdict
from .security import SecretManager, AuditLogger
from .validation import (
    validate_amount, validate_currency, validate_agent_id,
    validate_item, validate_quote_not_expired, validate_amount_match,
)
from .errors import GoalHijackError, UnauthorizedRefundError, RateLimitError, LowTrustError

MAX_PAYS_PER_BUYER = int(os.environ.get("PRAVA_MAX_PAYS_PER_BUYER", "10"))

class PravaPaymentsPlugin:
    def __init__(self, api_key: str | None = None, env: str = "sandbox") -> None:
        raw = api_key or os.environ["PRAVA_API_KEY"]
        self._client = PravaClient(SecretManager(raw), env)
        self._audit  = AuditLogger()
        self._quotes:   dict[str, Quote] = {}
        self._payments: dict[str, tuple[PaymentResult, str]] = {}  # pid → (result, buyer)
        self._pay_counts: dict[str, int] = defaultdict(int)         # buyer → count

    async def quote(self, buyer, seller, amount, currency="USD", item="") -> Quote:
        validate_agent_id(str(buyer), "buyer")
        validate_agent_id(str(seller), "seller")
        validate_amount(amount)
        validate_currency(currency)
        clean_item = validate_item(item)

        self._audit.quote_requested(str(buyer), str(seller), amount, currency)

        resp = await self._client.post("/sessions/quote", {
            "buyer_id": str(buyer), "seller_id": str(seller),
            "amount": amount, "currency": currency,
            "item_description": clean_item,
        })
        quote = Quote(
            quote_id=resp["quote_id"], buyer=buyer, seller=seller,
            amount=amount, currency=currency, item=clean_item,
            expires_at=resp["expires_at"],
        )
        self._quotes[quote.quote_id] = quote
        self._audit.quote_received(resp["quote_id"][:8], resp["expires_at"])
        return quote

    async def pay(self, quote_id, buyer, seller, *, trust_plugin=None) -> PaymentResult:
        validate_agent_id(str(buyer), "buyer")
        validate_agent_id(str(seller), "seller")

        # Rate limiter (ASI02)
        if self._pay_counts[str(buyer)] >= MAX_PAYS_PER_BUYER:
            self._audit.rate_limit_exceeded(str(buyer))
            raise RateLimitError(f"Buyer {buyer} exceeded max pay attempts")

        # Trust gate
        if trust_plugin is not None:
            score = await trust_plugin.score(seller)
            if score.score < 0.4:
                self._audit.trust_check_failed(str(seller), score.score)
                raise LowTrustError(f"Seller trust {score.score:.2f} < 0.4")
            self._audit.trust_check_passed(str(seller), score.score)

        # Ownership + goal hijack check (ASI01)
        quote = self._quotes.get(quote_id)
        if quote is None:
            raise ValueError(f"Unknown quote_id")
        if str(quote.buyer) != str(buyer):
            self._audit.goal_hijack_detected(str(quote.buyer), str(buyer))
            raise GoalHijackError("buyer mismatch — possible goal hijack")
        if str(quote.seller) != str(seller):
            self._audit.goal_hijack_detected(str(quote.seller), str(seller))
            raise GoalHijackError("seller mismatch — possible goal hijack")

        # Local TTL check (avoids unnecessary Prava call)
        validate_quote_not_expired(quote)

        self._audit.pay_initiated(str(buyer), str(seller), quote.amount, quote.currency)
        resp = await self._client.post(f"/sessions/{quote_id}/pay", {
            "buyer_id": str(buyer), "seller_id": str(seller),
        })

        # Price manipulation check (ASI02 + PCI REQ-6)
        if "amount" in resp:
            validate_amount_match(quote, float(resp["amount"]))

        result = PaymentResult(
            payment_id=resp["payment_id"], quote_id=quote_id,
            status=resp["status"], visa_token_ref=resp.get("visa_token_ref"),
            settled_at=resp.get("settled_at"),
        )
        self._payments[result.payment_id] = (result, str(buyer))
        self._pay_counts[str(buyer)] += 1
        self._audit.pay_result(resp["payment_id"][:8], resp["status"])
        return result

    async def verify(self, payment_id) -> PaymentStatus:
        validate_agent_id(payment_id, "payment_id")
        self._audit.verify_called(payment_id[:8])
        resp = await self._client.get(f"/sessions/{payment_id}/status")
        return PaymentStatus(
            payment_id=payment_id, status=resp["status"], checked_at=resp["timestamp"]
        )

    async def refund(self, payment_id, reason="", *, buyer=None) -> RefundResult:
        validate_agent_id(payment_id, "payment_id")
        entry = self._payments.get(payment_id)
        if entry is None:
            raise ValueError("Unknown payment_id")

        cached_result, original_buyer = entry

        # Ownership check (ASI03)
        if buyer is not None and str(buyer) != original_buyer:
            self._audit.unauthorized_refund_attempt(payment_id[:8], str(buyer))
            raise UnauthorizedRefundError("Caller did not initiate this payment")

        if cached_result.status != "settled":
            raise RefundNotAllowedError(f"Payment status is '{cached_result.status}', not 'settled'")

        self._audit.refund_initiated(payment_id[:8], reason)
        resp = await self._client.post(f"/sessions/{payment_id}/refund", {"reason": reason[:64]})
        result = RefundResult(
            refund_id=resp["refund_id"], payment_id=payment_id, status=resp["status"]
        )
        self._audit.refund_result(payment_id[:8], resp["status"])
        return result
```

---

## `errors.py` — complete hierarchy

```python
class PravaError(Exception):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code

# Network / infrastructure
class NetworkError(PravaError): pass
class CircuitOpenError(PravaError): pass
class AuthError(PravaError): pass

# Business logic — Prava API
class QuoteExpiredError(PravaError): pass
class InsufficientFundsError(PravaError): pass
class RefundNotAllowedError(PravaError): pass

# Security — detected by plugin
class GoalHijackError(PravaError): pass          # ASI01
class RateLimitError(PravaError): pass           # ASI02
class PriceManipulationError(PravaError): pass   # ASI02 + PCI REQ-6
class UnauthorizedRefundError(PravaError): pass  # ASI03
class LowTrustError(PravaError): pass            # Trust gate

# Validation
class ValidationError(PravaError): pass
class AmountValidationError(ValidationError): pass
class CurrencyValidationError(ValidationError): pass
class AgentIdValidationError(ValidationError): pass
```

---

## CI pipeline — full gates

```yaml
# .github/workflows/ci.yml
name: CI
on: [push, pull_request]
jobs:
  quality:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install "packages/nest-plugin-prava[dev]"

      # Static analysis gates — must pass before tests
      - run: mypy --strict src/nest_plugin_prava/
      - run: ruff check src/ tests/

      # Unit tests — zero network, full coverage
      - run: pytest tests/test_plugin.py tests/test_client.py tests/test_security.py tests/test_validation.py
               --cov=nest_plugin_prava --cov-report=term-missing --cov-fail-under=90 -v

      # Integration tests — Prava Sandbox, only with secret
      - run: pytest tests/test_integration.py -m integration -v
        if: ${{ env.PRAVA_API_KEY != '' }}
        env:
          PRAVA_API_KEY: ${{ secrets.PRAVA_API_KEY }}
          PRAVA_ENV: sandbox
```
