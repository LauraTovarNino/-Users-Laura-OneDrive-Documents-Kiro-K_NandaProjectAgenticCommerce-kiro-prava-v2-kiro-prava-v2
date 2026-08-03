"""conftest.py — pytest configuration for nest-payments-prava v2."""

import pytest


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "integration: marks tests that require PRAVA_API_KEY and hit the real Prava Sandbox",
    )
