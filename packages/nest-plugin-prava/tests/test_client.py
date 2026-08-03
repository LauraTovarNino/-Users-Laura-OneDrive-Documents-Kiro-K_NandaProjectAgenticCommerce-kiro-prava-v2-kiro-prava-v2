"""
test_client.py — Unit tests for PravaClient (v2).

Tests: idempotency keys, retry logic, circuit breaker, 429 handling,
       auth error fast-fail, 422 mapping, TLS enforcement.
All HTTP is mocked — zero network calls.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from nest_plugin_prava.client import PravaClient
from nest_plugin_prava.errors import (
    AuthError,
    CircuitOpenError,
    InsufficientFundsError,
    NetworkError,
    PravaError,
    QuoteExpiredError,
    RefundNotAllowedError,
)
from nest_plugin_prava.security import CircuitBreaker, CircuitState, SecretManager

from tests.fixtures.prava_responses import QUOTE_RESPONSE


def make_client() -> PravaClient:
    return PravaClient(SecretManager("test-key-abcdefgh"), env="sandbox")


def make_mock_response(status_code: int, body: dict) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = body
    resp.text = str(body)
    resp.headers = {}
    return resp


def make_mock_client(responses: list) -> MagicMock:
    """Build a mock httpx.AsyncClient that returns responses in order."""
    call_count = 0

    async def fake_request(method: str, url: str, **kwargs):  # type: ignore
        nonlocal call_count
        resp = responses[min(call_count, len(responses) - 1)]
        call_count += 1
        if isinstance(resp, Exception):
            raise resp
        return resp

    mock_client = MagicMock()
    mock_client.request = fake_request
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    return mock_client


# ---------------------------------------------------------------------------
# Idempotency key
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_post_includes_idempotency_key() -> None:
    """Every POST must send an Idempotency-Key header."""
    client = make_client()
    captured_headers: dict = {}

    async def capture_request(method: str, url: str, **kwargs):  # type: ignore
        captured_headers.update(kwargs.get("headers", {}))
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = QUOTE_RESPONSE
        return resp

    mock_client = MagicMock()
    mock_client.request = capture_request
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        await client.post("/sessions/quote", {"buyer_id": "b", "seller_id": "s"})

    assert "Idempotency-Key" in captured_headers


@pytest.mark.asyncio
async def test_get_no_idempotency_key() -> None:
    """GET requests must NOT include Idempotency-Key."""
    client = make_client()
    captured_headers: dict = {}

    async def capture_request(method: str, url: str, **kwargs):  # type: ignore
        captured_headers.update(kwargs.get("headers", {}))
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"status": "settled", "timestamp": "2026-01-01T00:00:00Z"}
        return resp

    mock_client = MagicMock()
    mock_client.request = capture_request
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        await client.get("/sessions/pay_xyz/status")

    assert "Idempotency-Key" not in captured_headers


# ---------------------------------------------------------------------------
# Retry logic
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_retry_on_timeout() -> None:
    """Client retries on TimeoutException and succeeds on 2nd attempt."""
    client = make_client()
    call_count = 0

    async def flaky(method: str, url: str, **kwargs):  # type: ignore
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise httpx.TimeoutException("timeout")
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = QUOTE_RESPONSE
        return resp

    mock_client = MagicMock()
    mock_client.request = flaky
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        with patch("nest_plugin_prava.client.asyncio.sleep", new_callable=AsyncMock):
            result = await client.get("/sessions/quote")

    assert result == QUOTE_RESPONSE
    assert call_count == 2


@pytest.mark.asyncio
async def test_max_retries_raises_network_error() -> None:
    """After max retries, NetworkError is raised with __cause__."""
    client = make_client()

    async def always_timeout(method: str, url: str, **kwargs):  # type: ignore
        raise httpx.TimeoutException("persistent timeout")

    mock_client = MagicMock()
    mock_client.request = always_timeout
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        with patch("nest_plugin_prava.client.asyncio.sleep", new_callable=AsyncMock):
            with pytest.raises(NetworkError) as exc_info:
                await client.get("/test")

    assert isinstance(exc_info.value.__cause__, httpx.TimeoutException)


# ---------------------------------------------------------------------------
# 429 handling
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_429_reads_retry_after_and_retries() -> None:
    """On 429, client reads Retry-After header, sleeps, then retries."""
    client = make_client()
    call_count = 0

    async def rate_limited(method: str, url: str, **kwargs):  # type: ignore
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            resp = MagicMock()
            resp.status_code = 429
            resp.headers = {"Retry-After": "2"}
            resp.json.return_value = {}
            return resp
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = QUOTE_RESPONSE
        return resp

    mock_client = MagicMock()
    mock_client.request = rate_limited
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        with patch("nest_plugin_prava.client.asyncio.sleep", new_callable=AsyncMock) as mock_sleep:
            result = await client.get("/test")

    assert result == QUOTE_RESPONSE
    mock_sleep.assert_called_once_with(2.0)


# ---------------------------------------------------------------------------
# Auth error fast-fail
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_401_raises_auth_error_no_retry() -> None:
    """401 raises AuthError immediately — no retry attempts."""
    client = make_client()
    call_count = 0

    async def unauthorized(method: str, url: str, **kwargs):  # type: ignore
        nonlocal call_count
        call_count += 1
        resp = MagicMock()
        resp.status_code = 401
        resp.text = "Unauthorized"
        return resp

    mock_client = MagicMock()
    mock_client.request = unauthorized
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        with pytest.raises(AuthError):
            await client.get("/test")

    assert call_count == 1  # no retry


# ---------------------------------------------------------------------------
# 422 mapping
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_422_maps_insufficient_funds() -> None:
    client = make_client()

    async def funds_error(method: str, url: str, **kwargs):  # type: ignore
        resp = MagicMock()
        resp.status_code = 422
        resp.json.return_value = {"error": "insufficient_funds", "message": "No funds"}
        resp.text = ""
        return resp

    mock_client = MagicMock()
    mock_client.request = funds_error
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        with pytest.raises(InsufficientFundsError):
            await client.post("/test", {})


@pytest.mark.asyncio
async def test_422_maps_quote_expired() -> None:
    client = make_client()

    async def expired(method: str, url: str, **kwargs):  # type: ignore
        resp = MagicMock()
        resp.status_code = 422
        resp.json.return_value = {"error": "quote_expired", "message": "Expired"}
        resp.text = ""
        return resp

    mock_client = MagicMock()
    mock_client.request = expired
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        with pytest.raises(QuoteExpiredError):
            await client.post("/test", {})


@pytest.mark.asyncio
async def test_422_maps_refund_not_allowed() -> None:
    client = make_client()

    async def not_allowed(method: str, url: str, **kwargs):  # type: ignore
        resp = MagicMock()
        resp.status_code = 422
        resp.json.return_value = {"error": "refund_not_allowed", "message": "Not settled"}
        resp.text = ""
        return resp

    mock_client = MagicMock()
    mock_client.request = not_allowed
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        with pytest.raises(RefundNotAllowedError):
            await client.post("/test", {})


# ---------------------------------------------------------------------------
# Circuit breaker integration
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_circuit_open_raises_immediately() -> None:
    """When circuit is OPEN, client raises CircuitOpenError without HTTP call."""
    client = make_client()
    client._circuit._state = CircuitState.OPEN
    client._circuit._last_failure_time = 9e18  # far future, won't expire

    call_count = 0

    async def should_not_be_called(method: str, url: str, **kwargs):  # type: ignore
        nonlocal call_count
        call_count += 1
        raise AssertionError("HTTP call made while circuit is OPEN")

    mock_client = MagicMock()
    mock_client.request = should_not_be_called
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        with pytest.raises(CircuitOpenError):
            await client.get("/test")

    assert call_count == 0


@pytest.mark.asyncio
async def test_5xx_raises_prava_error() -> None:
    """A 500 response raises PravaError immediately without retry."""
    client = make_client()

    async def server_error(method: str, url: str, **kwargs):  # type: ignore
        resp = MagicMock()
        resp.status_code = 500
        resp.text = "Internal Server Error"
        return resp

    mock_client = MagicMock()
    mock_client.request = server_error
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        with pytest.raises(PravaError) as exc_info:
            await client.get("/test")

    assert exc_info.value.status_code == 500


@pytest.mark.asyncio
async def test_map_422_handles_invalid_json() -> None:
    """_map_422 falls back to empty body when resp.json() raises."""
    client = make_client()

    async def bad_json_422(method: str, url: str, **kwargs):  # type: ignore
        resp = MagicMock()
        resp.status_code = 422
        resp.json.side_effect = ValueError("not json")
        resp.text = "bad body"
        return resp

    mock_client = MagicMock()
    mock_client.request = bad_json_422
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        with pytest.raises(PravaError):
            await client.post("/test", {})


@pytest.mark.asyncio
async def test_circuit_records_failure_on_timeout() -> None:
    """Timeout increments the circuit breaker failure count."""
    client = make_client()
    initial_count = client._circuit._failure_count

    async def timeout(method: str, url: str, **kwargs):  # type: ignore
        raise httpx.TimeoutException("timeout")

    mock_client = MagicMock()
    mock_client.request = timeout
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client):
        with patch("nest_plugin_prava.client.asyncio.sleep", new_callable=AsyncMock):
            with pytest.raises(NetworkError):
                await client.get("/test")

    assert client._circuit._failure_count > initial_count


# ---------------------------------------------------------------------------
# TLS enforcement
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_tls_verify_always_true() -> None:
    """httpx.AsyncClient must always be created with verify=True."""
    client = make_client()
    captured_kwargs: dict = {}

    original_init = httpx.AsyncClient.__init__

    def patched_init(self, **kwargs):  # type: ignore
        captured_kwargs.update(kwargs)
        # Don't actually create a real client
        self._transport = None

    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = QUOTE_RESPONSE

    async def fake_request(method: str, url: str, **kwargs):  # type: ignore
        return resp

    mock_client = MagicMock()
    mock_client.request = fake_request
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with patch("nest_plugin_prava.client.httpx.AsyncClient", return_value=mock_client) as MockClient:
        await client.get("/test")
        # Check the constructor was called with verify=True
        call_kwargs = MockClient.call_args.kwargs
        assert call_kwargs.get("verify") is True
