"""Unit tests for v1.11.0 client, config, user_agent, warn_unclosed, ssl_context, and stream retries."""

from __future__ import annotations

import asyncio
import gc
import io
import ssl
import warnings
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx2
import pytest
import requests

from mailjet_rest import AsyncClient, Client, Config
from mailjet_rest.errors import MailjetApiError
from mailjet_rest.utils.transport_security import create_tls_context, validate_ssl_context


class _UnseekableStream:
    """Minimal unseekable readable stream for retry-safety tests."""

    def __init__(self, payload: bytes) -> None:
        self._buf = payload
        self._pos = 0

    def read(self, size: int = -1) -> bytes:
        if self._pos >= len(self._buf):
            return b""
        if size < 0:
            chunk = self._buf[self._pos :]
            self._pos = len(self._buf)
            return chunk
        chunk = self._buf[self._pos : self._pos + size]
        self._pos += len(chunk)
        return chunk

    def seekable(self) -> bool:
        return False


def test_user_agent_prefix_and_crlf_validation() -> None:
    """Custom user_agent prefixes default UA and rejects CRLF/non-str inputs."""
    cfg = Config(user_agent="  my-service/2.1  ")
    assert cfg.user_agent == "my-service/2.1"
    assert cfg.effective_user_agent.startswith("my-service/2.1 mailjet-apiv3-python/")

    with Client(auth=("pub", "priv"), user_agent="my-service/2.1") as client:
        assert client.session.headers["User-Agent"] == cfg.effective_user_agent

    async def _check_async() -> None:
        async with AsyncClient(auth=("pub", "priv"), user_agent="my-service/2.1") as aclient:
            assert aclient.session.headers["User-Agent"] == cfg.effective_user_agent

    asyncio.run(_check_async())

    # Blank whitespace normalizes to None
    blank_cfg = Config(user_agent="   ")
    assert blank_cfg.user_agent is None
    assert blank_cfg.effective_user_agent.startswith("mailjet-apiv3-python/")

    for bad_ua in ("bad\r\nX-Injected: 1", "bad\nua", "bad\rua"):
        with pytest.raises(ValueError, match="CRLF"):
            Config(user_agent=bad_ua)

    with pytest.raises(TypeError, match="user_agent must be a str or None"):
        Config(user_agent=123)  # type: ignore[arg-type]


def test_config_repr_redacts_secrets() -> None:
    """Config.__repr__ redacts auth/secret/password/token fields and keeps non-secret fields visible."""
    cfg = Config(user_agent="safe-app/1.0")
    assert "user_agent='safe-app/1.0'" in repr(cfg)

    @dataclass(repr=False)
    class _ExtendedConfig(Config):
        auth: tuple[str, str] = ("my_pub_key_123", "my_super_secret_456")
        api_secret: str = "secret_xyz"  # pragma: allowlist secret
        api_token: str = "token_abc"  # pragma: allowlist secret

    ext_cfg = _ExtendedConfig(user_agent="safe-app/1.0")
    rendered = repr(ext_cfg)
    assert "my_pub_key_123" not in rendered
    assert "my_super_secret_456" not in rendered
    assert "secret_xyz" not in rendered
    assert "token_abc" not in rendered
    assert "auth='***'" in rendered
    assert "api_secret='***'" in rendered
    assert "api_token='***'" in rendered
    assert "user_agent='safe-app/1.0'" in rendered


def test_warn_unclosed_weakref_finalizer_sync_and_async_disarmed_on_close() -> None:
    """Opt-in warn_unclosed=True warns on GC when unclosed, disarms on close, and creates no __del__ cycles."""
    gc.collect()
    with warnings.catch_warnings(record=True) as closed_warnings:
        warnings.simplefilter("always", ResourceWarning)
        with Client(auth=("pub", "priv"), warn_unclosed=True) as closed_client:
            _ = closed_client.session
        del closed_client
        gc.collect()
    assert not [w for w in closed_warnings if issubclass(w.category, ResourceWarning)]
    assert not gc.garbage

    with pytest.warns(ResourceWarning, match="Unclosed Mailjet Client session"):
        unclosed_client = Client(auth=("pub", "priv"), warn_unclosed=True)
        _ = unclosed_client.session
        del unclosed_client
        gc.collect()

    async def _check_async_closed() -> None:
        async with AsyncClient(auth=("pub", "priv"), warn_unclosed=True) as closed_async:
            _ = closed_async.session

    gc.collect()
    with warnings.catch_warnings(record=True) as async_closed_warnings:
        warnings.simplefilter("always", ResourceWarning)
        asyncio.run(_check_async_closed())
        gc.collect()
    assert not [w for w in async_closed_warnings if issubclass(w.category, ResourceWarning)]


def test_custom_ssl_context_injection_and_validation() -> None:
    """Valid custom SSLContext is accepted by Client/AsyncClient; insecure contexts are rejected."""
    custom_ctx = create_tls_context()
    with Client(auth=("pub", "priv"), ssl_context=custom_ctx) as client:
        assert client.config.ssl_context is custom_ctx

    async def _check_async() -> None:
        async with AsyncClient(auth=("pub", "priv"), ssl_context=custom_ctx) as aclient:
            assert aclient.config.ssl_context is custom_ctx

    asyncio.run(_check_async())

    with pytest.raises(TypeError, match="SSLContext"):
        validate_ssl_context("not-a-context")  # type: ignore[arg-type]

    no_verify_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    no_verify_ctx.check_hostname = False
    no_verify_ctx.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError, match="CERT_REQUIRED"):
        Config(ssl_context=no_verify_ctx)

    no_hostname_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    no_hostname_ctx.verify_mode = ssl.CERT_REQUIRED
    no_hostname_ctx.check_hostname = False
    with pytest.raises(ValueError, match="check_hostname"):
        Config(ssl_context=no_hostname_ctx)


def test_sync_stream_rewind_retry_vs_unseekable_no_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sync Client rewinds seekable BytesIO on 503 retry, and refuses to retry unseekable streams."""
    monkeypatch.setattr("mailjet_rest.utils.retry.time.sleep", lambda _s: None)

    seekable_bodies: list[bytes] = []
    seekable_stream = io.BytesIO(b"sync-seekable-payload")

    def _make_response(status_code: int, body: bytes) -> requests.Response:
        resp = requests.Response()
        resp.status_code = status_code
        resp._content = body
        resp.headers["Content-Type"] = "application/json" if status_code == 200 else "text/plain"
        resp.url = "https://api.mailjet.com/v3/DATA/batchjob/csverror/text:csv"
        return resp

    def _mock_seekable_request(**kwargs: Any) -> requests.Response:
        body = kwargs["data"].read()
        seekable_bodies.append(body)
        if len(seekable_bodies) == 1:
            return _make_response(503, b"busy")
        return _make_response(200, b'{"ok":true}')

    with Client(auth=("pub", "priv"), max_retries=1) as client:
        with patch.object(client.session, "request", side_effect=_mock_seekable_request):
            resp = client.api_call(
                "POST",
                "https://api.mailjet.com/v3/DATA/batchjob/csverror/text:csv",
                data=seekable_stream,
                headers={"Content-Type": "text/csv"},
            )
            assert resp.status_code == 200
    assert seekable_bodies == [b"sync-seekable-payload", b"sync-seekable-payload"]

    unseekable_calls = 0
    unseekable_stream = _UnseekableStream(b"sync-oneshot-payload")

    def _mock_unseekable_request(**_kwargs: Any) -> requests.Response:
        nonlocal unseekable_calls
        unseekable_calls += 1
        return _make_response(503, b"busy")

    with Client(auth=("pub", "priv"), max_retries=2) as client:
        with patch.object(client.session, "request", side_effect=_mock_unseekable_request):
            with pytest.raises(MailjetApiError) as exc_info:
                client.api_call(
                    "POST",
                    "https://api.mailjet.com/v3/DATA/batchjob/csverror/text:csv",
                    data=unseekable_stream,
                    headers={"Content-Type": "text/csv"},
                )
            assert exc_info.value.status_code == 503
    assert unseekable_calls == 1


def test_async_seekable_stream_rewinds_on_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """AsyncClient rewinds seekable BytesIO streams across 503 retries."""

    async def _run() -> None:
        monkeypatch.setattr(asyncio, "sleep", AsyncMock())
        stream = io.BytesIO(b"async-seekable-payload")
        sent_bodies: list[bytes] = []

        def _handler(request: Any) -> Any:
            sent_bodies.append(request.content)
            if len(sent_bodies) == 1:
                return httpx2.Response(503, text="retry me", request=request)
            return httpx2.Response(200, json={"OK": True}, request=request)

        transport = httpx2.MockTransport(_handler)
        async with AsyncClient(auth=("pub", "priv"), transport=transport, max_retries=1) as aclient:
            resp = await aclient.api_call(
                "POST",
                "https://api.mailjet.com/v3/DATA/batchjob/csverror/text:csv",
                data=stream,
                headers={"Content-Type": "text/csv"},
            )
            assert resp.status_code == 200
        assert sent_bodies == [b"async-seekable-payload", b"async-seekable-payload"]

    asyncio.run(_run())
