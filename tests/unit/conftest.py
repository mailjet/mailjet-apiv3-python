"""Shared offline fixtures for pure unit test suites."""

from __future__ import annotations

from collections.abc import Generator

import pytest

from mailjet_rest import Client


@pytest.fixture
def client_offline() -> Generator[Client, None, None]:
    """Return an un-networked synchronous Client instance for unit routing/dispatch checks."""
    with Client(auth=("api_key", "api_secret")) as client:
        yield client
