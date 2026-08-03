# nest-payments-prava — Project Context

## What this project is

A **payments-layer plugin for NANDA Town** (`nest-core`) connecting to Prava's Agentic Payments Sandbox via Visa Network Tokens. Submission for the Agentic Commerce Hackathon (July 31 – August 2, 2026), Project NANDA track. PR target: `github.com/projnanda/nandatown` under `packages/nest-plugin-prava/`.

## Compliance posture

This plugin is designed to meet the highest applicable security standards:

- **PCI DSS v4.0.1** (mandatory since March 31, 2025) — Requirements 3, 6, 7, 8, 10, 11, 12 apply directly to this plugin as a payment-adjacent system component
- **OWASP Top 10 for Agentic Applications 2026** (ASI01–ASI10) — especially ASI01 Goal Hijack, ASI02 Tool Misuse, ASI03 Privilege Abuse, ASI07 Inter-Agent Communication, ASI08 Cascading Failures
- **OWASP Top 10 for LLM Applications 2025** — prompt injection, insecure output handling, supply chain
- **NIST AI RMF 1.0** — Govern, Map, Measure, Manage control families
- **ISO/IEC 27001** — information security management principles
- **SOC 2 Type II** principles — security, availability, processing integrity, confidentiality

This is a sandbox/hackathon context. Controls are implemented as if targeting production-grade compliance. Where a full production control (e.g. HSM for key storage) is not feasible in the sandbox, the code implements the pattern and documents the production gap explicitly.

## Tech stack

- **Language**: Python 3.12 — no exceptions
- **HTTP**: `httpx` async only — never `requests`, never `aiohttp`
- **Secrets**: `SecretStr` from `pydantic` for all sensitive values — never plain `str` for keys
- **Crypto**: `cryptography` library for any hashing or signing — never `hashlib` alone for security primitives
- **Build**: `hatchling`, managed with `uv`
- **Tests**: `pytest` + `pytest-asyncio` + `pytest-cov` (coverage ≥ 90%)
- **Linting**: `ruff` + `mypy --strict`
- **NANDA Town**: `nest-core` payments layer interface

## Repository layout

```
packages/nest-plugin-prava/
├── pyproject.toml
├── README.md
├── SECURITY.md               ← vulnerability reporting policy
├── src/nest_plugin_prava/
│   ├── __init__.py
│   ├── plugin.py             ← PravaPaymentsPlugin (public interface)
│   ├── client.py             ← PravaClient (HTTP, retry, idempotency)
│   ├── models.py             ← frozen dataclasses
│   ├── errors.py             ← typed exception hierarchy
│   ├── security.py           ← SecretManager, ScrubFilter, AuditLogger
│   └── validation.py         ← input validators, amount guard, quote TTL check
├── scenarios/
│   └── prava_commerce.yaml
└── tests/
    ├── conftest.py
    ├── test_plugin.py
    ├── test_client.py
    ├── test_security.py
    ├── test_validation.py
    ├── test_integration.py
    └── fixtures/prava_responses.py
```

## Non-negotiable rules

### Data handling
- NEVER store or log `pan`, `cvv`, `expiry`, `card_number`, `visa_token_ref` raw values anywhere
- NEVER pass API keys as plain `str` — always `SecretStr`; call `.get_secret_value()` only at the last moment before the HTTP call, inside `client.py`
- NEVER log full payment IDs — log only first 8 chars + `***` suffix
- NEVER include payment data in exception messages — scrub before raising

### HTTP / network
- NEVER use synchronous I/O — always `async/await`
- NEVER use `time.sleep` — always `await asyncio.sleep`
- EVERY POST must carry a `uuid4` `Idempotency-Key` header
- TLS verification MUST be enabled — never `verify=False`
- Custom header `X-Nanda-Client: nest-payments-prava/1.0` on every request

### Entry point
- The entry point key MUST be exactly `prava` under `nest.plugins.payments`

### Code quality
- All functions fully type-annotated — `mypy --strict` must pass
- Every `async def` touching the network covered by a unit test with mocked HTTP
- `@dataclass(frozen=True)` for all models
- No bare `except Exception` — always catch specific types
- No `print()` statements — use structured logging via `AuditLogger`
