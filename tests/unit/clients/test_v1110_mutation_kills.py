"""Mutation-killing boundary, operator-flip, and default-value contract tests for v1.11.0."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import io
import ssl
import time
from typing import Any

import pytest

import mailjet_rest._httpx_compat as httpx_compat
import mailjet_rest._json as mj_json
from mailjet_rest import AsyncClient, Client, Config, MockMailjetClient, MockResponse
from mailjet_rest.client import BaseClient
from mailjet_rest.utils.guardrails import SecurityGuard
from mailjet_rest.utils.retry import (
    MAX_RETRY_DELAY,
    TRANSIENT_STATUS_CODES,
    compute_retry_delay,
    has_unseekable_stream,
)
from mailjet_rest.utils.transport_security import (
    PREFERRED_TLS_GROUPS_DEFAULT,
    PREFERRED_TLS_GROUPS_STRICT,
    create_tls_context,
    validate_ssl_context,
)
from mailjet_rest.webhooks import (
    MAX_WEBHOOK_PAYLOAD_BYTES,
    parse_webhook_batch,
    parse_webhook_event,
    verify_webhook_payload,
    verify_webhook_signature,
)


def test_config_and_client_default_contracts() -> None:
    """Pin exact Config and BaseClient default values to kill default/constant mutants."""
    cfg = Config()
    assert cfg.version == "v3"
    assert cfg.api_url == "https://api.mailjet.com/"
    assert cfg.user_agent == Config.DEFAULT_USER_AGENT
    assert cfg.timeout == 60.0
    assert cfg.dry_run is False
    assert cfg.enable_security_audit is False
    assert cfg.verify is True
    assert cfg.auto_idempotency_mode == "fingerprint"
    assert cfg.pool_connections == 100
    assert cfg.pool_maxsize == 100
    assert cfg.warn_unclosed is False
    assert cfg.max_retries == 3
    assert cfg.trust_env is False
    assert cfg.ssl_context is None
    assert Config.MAX_RETRIES_LIMIT == 20
    assert Config.DEFAULT_USER_AGENT.startswith("mailjet-apiv3-python/v")
    assert cfg.effective_user_agent == Config.DEFAULT_USER_AGENT

    assert BaseClient._MUTATING_METHODS == frozenset({"POST", "PUT", "DELETE"})  # ruff: ignore[private-member-access]
    assert BaseClient._MAX_ERROR_DETAIL_CHARS == 1024  # ruff: ignore[private-member-access]

    with Client(auth=("pub", "priv")) as client:
        assert client.config.warn_unclosed is False
        assert client.config.max_retries == 3

    if httpx_compat.HAS_HTTPX2:
        import asyncio

        async def _check_async() -> None:
            async with AsyncClient(auth=("pub", "priv")) as aclient:
                assert aclient.config.warn_unclosed is False
                assert aclient.config.max_retries == 3

        asyncio.run(_check_async())


def test_json_and_httpx_compat_contracts() -> None:
    """Pin _json and _httpx_compat boolean and serialization invariants."""
    assert isinstance(mj_json.HAS_ORJSON, bool)
    assert mj_json.dumps({"b": 1, "a": 2}, sort_keys=True) == '{"a":2,"b":1}'
    assert mj_json.loads(b'{"k":1}') == {"k": 1}

    expected_httpx2 = importlib.util.find_spec("httpx2") is not None
    assert httpx_compat.HAS_HTTPX2 is expected_httpx2
    if expected_httpx2:
        assert httpx_compat.get_httpx2() is not None
        assert httpx_compat.require_httpx2() is httpx_compat.get_httpx2()


def test_transport_security_and_guardrails_boundaries(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin TLS group tuples, SSLContext validation, and timeout bounds."""
    assert PREFERRED_TLS_GROUPS_DEFAULT[0] == "SecP384r1MLKEM1024"
    assert PREFERRED_TLS_GROUPS_STRICT[0] == "SecP384r1MLKEM1024"
    assert len(PREFERRED_TLS_GROUPS_DEFAULT) > len(PREFERRED_TLS_GROUPS_STRICT)

    monkeypatch.delenv("MAILJET_TLS_STRICT_PQC", raising=False)
    ctx = create_tls_context()
    assert validate_ssl_context(ctx) is ctx
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True

    assert SecurityGuard.validate_timeout(0.001) == 0.001
    assert SecurityGuard.validate_timeout(86400) == 86400.0
    with pytest.raises(ValueError, match="strictly positive finite number"):
        SecurityGuard.validate_timeout(0.0)
    with pytest.raises(ValueError, match="86400"):
        SecurityGuard.validate_timeout(86400.001)


def test_retry_boundaries_and_stream_seekability() -> None:
    """Pin MAX_RETRY_DELAY, TRANSIENT_STATUS_CODES, Retry-After clamping, and seekable stream detection."""
    assert MAX_RETRY_DELAY == 60.0
    assert TRANSIENT_STATUS_CODES == frozenset({429, 500, 502, 503, 504})
    assert compute_retry_delay(0, retry_after_header="0") == 0.0
    assert compute_retry_delay(0, retry_after_header="60.1") == 60.0
    assert 0.0 <= compute_retry_delay(0, retry_after_header="-1") <= 1.0

    buf = io.BytesIO(b"seekable")
    assert has_unseekable_stream(buf, None) is False
    assert has_unseekable_stream(None, None) is False


def test_testing_and_webhooks_boundaries() -> None:
    """Pin MockResponse status boundaries and webhook verification/parsing contracts."""
    assert MockResponse(status_code=199).is_success is False
    assert MockResponse(status_code=200).is_success is True
    assert MockResponse(status_code=299).is_success is True
    assert MockResponse(status_code=300).is_success is False
    assert MockResponse(status_code=399).ok is True
    assert MockResponse(status_code=400).ok is False

    with MockMailjetClient() as mc:
        assert mc.default_status == 200
        assert mc.sent_requests == []

    assert MAX_WEBHOOK_PAYLOAD_BYTES == 5 * 1024 * 1024
    secret = "whsec_mut_test"  # pragma: allowlist secret
    payload = b'{"event":"sent","MessageID":7}'
    sig = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    now = int(time.time())
    assert verify_webhook_signature(payload, sig, secret, timestamp_unix=now, max_age_seconds=0) is True
    assert verify_webhook_signature(payload, sig, secret, timestamp_unix=now - 1, max_age_seconds=0) is False
    assert verify_webhook_payload(payload, secret, signature=sig) is True
    assert parse_webhook_event(payload, secret, signature=sig)["MessageID"] == 7
    batch: list[dict[str, Any]] = parse_webhook_batch(payload, secret, signature=sig)
    assert len(batch) == 1
