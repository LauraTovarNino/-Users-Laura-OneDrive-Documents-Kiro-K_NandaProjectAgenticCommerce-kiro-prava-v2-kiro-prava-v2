"""
client.py — PravaClient: async HTTP with retry, circuit breaker, idempotency.

Security controls:
- TLS verify=True hardcoded (PCI REQ-4)
- SecretStr key, accessed only via SecretManager (PCI REQ-7)
- Idempotency-Key UUID4 on every POST (prevents double-charge on retry)
- Circuit breaker (ASI08 — prevents cascading failures)
- Exponential backoff + jitter (prevents thundering herd)
- 429 handling with Retry-After
"""

from __future__ import annotations

import asyncio
import os
import random
import uuid
from typing import Any

import httpx

from .errors import (
    AuthError,
    CircuitOpenError,
    InsufficientFundsError,
    NetworkError,
    PravaError,
    QuoteExpiredError,
    RefundNotAllowedError,
)
from .security import AuditLogger, CircuitBreaker, SecretManager

PRAVA_URLS: dict[str, str] = {
    "sandbox":    "https://sandbox.prava.space/api/v1",
    "production": "https://api.prava.space/api/v1",
}

# Maps 422 error codes to typed exceptions
_ERROR_MAP: dict[str, type[PravaError]] = {
    "insufficient_funds":  InsufficientFundsError,
    "quote_expired":       QuoteExpiredError,
    "refund_not_allowed":  RefundNotAllowedError,
}

_STATIC_HEADERS: dict[str, str] = {
    "Content-Type":   "application/json",
    "X-Nanda-Client": "nest-payments-prava/2.0",
}


class PravaClient:
    """Async HTTP client for the Prava Payments API.

    Parameters
    ----------
    secret_mgr:
        SecretManager wrapping the Prava API key.
    env:
        ``"sandbox"`` or ``"production"``.
    """

    def __init__(self, secret_mgr: SecretManager, env: str = "sandbox") -> None:
        assert env in PRAVA_URLS, f"Unknown Prava env {env!r}"
        self._base: str = PRAVA_URLS[env]
        self._secret: SecretManager = secret_mgr
        self._timeout: float = float(os.environ.get("PRAVA_TIMEOUT_SEC", "10"))
        self._retries: int = int(os.environ.get("PRAVA_MAX_RETRIES", "3"))
        self._circuit: CircuitBreaker = CircuitBreaker()
        self._audit: AuditLogger = AuditLogger()
        self._circuit.attach_audit(self._audit)
        # TLS hardcoded — never override via config (PCI REQ-4)
        self._verify_tls: bool = True

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    async def post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        """POST with fresh idempotency key. Calls _request internally."""
        headers = self._auth_headers()
        headers["Idempotency-Key"] = str(uuid.uuid4())
        return await self._request("POST", path, headers=headers, json=body)

    async def get(self, path: str) -> dict[str, Any]:
        """GET — no idempotency key needed."""
        return await self._request("GET", path, headers=self._auth_headers())

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _auth_headers(self) -> dict[str, str]:
        headers = dict(_STATIC_HEADERS)
        headers["Authorization"] = self._secret.get_auth_header()
        self._secret.reset_access_count()
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Retry loop with exponential backoff + jitter and circuit breaker.

        Retry schedule (transient errors only):
            attempt 0 → sleep (1 + jitter)s
            attempt 1 → sleep (2 + jitter)s
            attempt 2 → sleep (4 + jitter)s
            attempt 3 → NetworkError raised

        4xx responses are NOT retried.
        429 reads Retry-After header, waits, retries once (outside retry budget).
        """
        if self._circuit.is_open():
            raise CircuitOpenError(
                "Prava circuit breaker is OPEN — request fast-failed"
            )

        url = f"{self._base}{path}"
        last_exc: Exception | None = None

        for attempt in range(self._retries + 1):
            try:
                async with httpx.AsyncClient(
                    timeout=self._timeout,
                    verify=self._verify_tls,
                ) as client:
                    resp = await client.request(method, url, **kwargs)

                # 429 — Prava rate limited us; wait and retry once
                if resp.status_code == 429:
                    retry_after = int(resp.headers.get("Retry-After", "60"))
                    await asyncio.sleep(float(retry_after))
                    async with httpx.AsyncClient(
                        timeout=self._timeout,
                        verify=self._verify_tls,
                    ) as client2:
                        resp = await client2.request(method, url, **kwargs)

                # 401 — bad key, fail immediately (no retry, no circuit increment)
                if resp.status_code == 401:
                    raise AuthError(
                        "Prava authentication failed — check PRAVA_API_KEY",
                        status_code=401,
                    )

                # 422 — business error, map to typed exception immediately
                if resp.status_code == 422:
                    raise self._map_422(resp)

                # Other non-200
                if resp.status_code != 200:
                    raise PravaError(
                        f"Prava returned {resp.status_code}: {resp.text[:200]}",
                        status_code=resp.status_code,
                    )

                # Success
                self._circuit.record_success()
                return resp.json()  # type: ignore[no-any-return]

            except (httpx.TimeoutException, httpx.ConnectError) as exc:
                last_exc = exc
                self._circuit.record_failure()
                self._audit.retry_attempt(attempt + 1, path, type(exc).__name__)
                if attempt < self._retries:
                    jitter = random.uniform(0, 0.5)
                    await asyncio.sleep((2 ** attempt) + jitter)
            except (AuthError, PravaError):
                raise  # typed errors propagate immediately, no retry

        raise NetworkError(
            f"Prava {method} {path} failed after {self._retries + 1} attempts",
        ) from last_exc

    def _map_422(self, resp: httpx.Response) -> PravaError:
        """Map a 422 response body to the appropriate typed exception."""
        try:
            body = resp.json()
        except Exception:
            body = {}
        error_code: str = body.get("error", "")
        message: str = body.get("message") or body.get("detail") or resp.text[:200]
        exc_class = _ERROR_MAP.get(error_code, PravaError)
        return exc_class(message, status_code=422)
