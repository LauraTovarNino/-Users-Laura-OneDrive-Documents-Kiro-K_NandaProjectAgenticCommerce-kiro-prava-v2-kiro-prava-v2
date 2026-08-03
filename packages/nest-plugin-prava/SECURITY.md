# Security Policy — nest-payments-prava

## Reporting vulnerabilities

If you discover a security vulnerability in this plugin, please report it **privately**.

- Email: security@nandatown.example  (replace with real contact before production)
- Do NOT open a public GitHub issue for security vulnerabilities
- Expected response time: 48 hours for acknowledgement, 7 days for initial assessment

Include in your report:
- Description of the vulnerability and its potential impact
- Steps to reproduce
- Affected version(s)
- Any suggested mitigations

## Compliance posture

This plugin targets the following standards:

| Standard | Scope |
|---|---|
| PCI DSS v4.0.1 | REQ-3, 4, 6, 7, 8, 10, 11, 12 |
| OWASP Agentic Top 10 2026 | ASI01, ASI02, ASI03, ASI04, ASI07, ASI08 |
| OWASP LLM Top 10 2025 | Prompt injection, insecure output, supply chain |
| NIST AI RMF 1.0 | Govern, Map, Measure, Manage |

## Controls implemented

- **Zero CHD storage**: no PAN, CVV, expiry, or card data stored anywhere
- **SecretStr wrapping**: API key never stored as plain string
- **ScrubFilter**: all log output scrubbed before write
- **Input validation**: every field validated before Prava API call
- **Goal hijack detection**: buyer/seller ownership checked on every pay()
- **Rate limiting**: per-buyer pay() call limit
- **Circuit breaker**: prevents cascading failures on Prava outage
- **TLS enforced**: verify=True hardcoded, never configurable

## Production gaps (sandbox limitations)

The following controls are designed but not fully implementable in sandbox:

| Gap | Description | Production solution |
|---|---|---|
| Certificate pinning | httpx does not support pinning without custom transport | HSM or trust store with pinned leaf cert |
| Key rotation | API key is static env var | Vault or AWS Secrets Manager with auto-rotation |
| HSM key storage | Key stored in env, not hardware | AWS CloudHSM or Azure Dedicated HSM |
| Audit log tamper-proofing | JSONL written to disk | SIEM ingestion with immutable log storage |
