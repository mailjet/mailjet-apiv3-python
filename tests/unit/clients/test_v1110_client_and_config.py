"""Unit tests for v1.11.0 client, config, user_agent, warn_unclosed, ssl_context, and stream retries."""

from __future__ import annotations

import asyncio
import gc
import io
import ssl
import warnings
import weakref
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
import requests

from mailjet_rest import AsyncClient, Client, Config
from mailjet_rest._httpx_compat import HAS_HTTPX2, get_httpx2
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
    assert Config.DEFAULT_USER_AGENT.startswith("mailjet-apiv3-python/v")
    default_cfg = Config()
    assert default_cfg.user_agent == Config.DEFAULT_USER_AGENT
    assert default_cfg.effective_user_agent == Config.DEFAULT_USER_AGENT

    cfg = Config(user_agent="  my-service/2.1  ")
    assert cfg.user_agent == "my-service/2.1"
    assert cfg.effective_user_agent == f"my-service/2.1 {Config.DEFAULT_USER_AGENT}"
    assert Config(user_agent=cfg.effective_user_agent).effective_user_agent == cfg.effective_user_agent

    with Client(auth=("pub", "priv"), user_agent="my-service/2.1") as client:
        assert client.session.headers["User-Agent"] == cfg.effective_user_agent

    if HAS_HTTPX2:

        async def _check_async() -> None:
            async with AsyncClient(auth=("pub", "priv"), user_agent="my-service/2.1") as aclient:
                assert aclient.session.headers["User-Agent"] == cfg.effective_user_agent

        asyncio.run(_check_async())

    # Blank whitespace and runtime None normalize to DEFAULT_USER_AGENT
    blank_cfg = Config(user_agent="   ")
    assert blank_cfg.user_agent == Config.DEFAULT_USER_AGENT
    assert blank_cfg.effective_user_agent == Config.DEFAULT_USER_AGENT

    none_cfg = Config(user_agent=None)  # type: ignore[arg-type]
    assert none_cfg.user_agent == Config.DEFAULT_USER_AGENT
    assert none_cfg.effective_user_agent == Config.DEFAULT_USER_AGENT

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

    if HAS_HTTPX2:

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

    if HAS_HTTPX2:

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


@pytest.mark.skipif(not HAS_HTTPX2, reason="httpx2 is not installed")
def test_async_seekable_stream_rewinds_on_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """AsyncClient rewinds seekable BytesIO streams across 503 retries."""
    httpx2_mod = get_httpx2()
    assert httpx2_mod is not None

    async def _run() -> None:
        monkeypatch.setattr(asyncio, "sleep", AsyncMock())
        stream = io.BytesIO(b"async-seekable-payload")
        sent_bodies: list[bytes] = []

        def _handler(request: Any) -> Any:
            sent_bodies.append(request.content)
            if len(sent_bodies) == 1:
                return httpx2_mod.Response(503, text="retry me", request=request)
            return httpx2_mod.Response(200, json={"OK": True}, request=request)

        transport = httpx2_mod.MockTransport(_handler)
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


def test_retry_has_unseekable_stream_and_run_sync_with_retries_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cover edge cases in has_unseekable_stream and run_sync_with_retries."""
    import logging

    from mailjet_rest.utils.retry import has_unseekable_stream, run_sync_with_retries

    monkeypatch.setattr("mailjet_rest.utils.retry.time.sleep", lambda _s: None)

    closed_stream = io.BytesIO(b"abc")
    closed_stream.close()
    assert has_unseekable_stream(closed_stream, None) is True

    class _NoSeekTell:
        def read(self, _n: int = -1) -> bytes:
            return b""

    assert has_unseekable_stream(_NoSeekTell(), None) is True

    class _BadTellBool:
        def read(self, _n: int = -1) -> bytes:
            return b""

        def seek(self, _pos: int, _whence: int = 0) -> int:
            return 0

        def tell(self) -> bool:
            return True

    assert has_unseekable_stream(_BadTellBool(), None) is True

    class _BadTellOSError:
        def read(self, _n: int = -1) -> bytes:
            return b""

        def seek(self, _pos: int, _whence: int = 0) -> int:
            return 0

        def tell(self) -> int:
            raise OSError("bad tell")

    assert has_unseekable_stream(_BadTellOSError(), None) is True

    log = logging.getLogger("mailjet_rest.test_retry")
    for bad_retries in (-1, True):
        with pytest.raises(ValueError, match="non-negative integer"):
            run_sync_with_retries(
                lambda: None,
                method="GET",
                url="https://api.mailjet.com/v3/REST/contact",
                raw_retries=bad_retries,
                max_retries_limit=3,
                allowed_methods=("GET",),
                transient_status_codes=frozenset({503}),
                max_delay=1.0,
                data=None,
                files=None,
                log=log,
                retryable_errors=(RuntimeError,),
            )

    def _raise_key_error() -> Any:
        raise KeyError("fatal")

    with pytest.raises(KeyError, match="fatal"):
        run_sync_with_retries(
            _raise_key_error,
            method="GET",
            url="https://api.mailjet.com/v3/REST/contact",
            raw_retries=1,
            max_retries_limit=3,
            allowed_methods=("GET",),
            transient_status_codes=frozenset({503}),
            max_delay=1.0,
            data=None,
            files=None,
            log=log,
            retryable_errors=(RuntimeError,),
            non_retryable_errors=(KeyError,),
        )

    class _SimpleResp:
        def __init__(self, status_code: int) -> None:
            self.status_code = status_code
            self.headers: dict[str, str] = {}

    attempts = 0

    def _flaky_send() -> _SimpleResp:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("transient")
        if attempts == 2:
            return _SimpleResp(503)
        return _SimpleResp(200)

    res = run_sync_with_retries(
        _flaky_send,
        method="GET",
        url="https://api.mailjet.com/v3/REST/contact",
        raw_retries=2,
        max_retries_limit=3,
        allowed_methods=("GET",),
        transient_status_codes=frozenset({503}),
        max_delay=1.0,
        data=None,
        files=None,
        log=log,
        retryable_errors=(RuntimeError,),
    )
    assert res.status_code == 200
    assert attempts == 3


def test_tr1_adapter_retry_suppression_and_generator_stream_detection() -> None:
    """TR-1: _DISABLE_ADAPTER_RETRIES forces zero adapter retries inside _execute_request only."""
    from mailjet_rest.utils.retry import has_unseekable_stream
    from mailjet_rest.utils.transport_security import _DISABLE_ADAPTER_RETRIES, _ZERO_RETRY

    assert has_unseekable_stream(io.BytesIO(b"abc"), None) is False
    assert has_unseekable_stream((b"x" for _ in range(1)), None) is True

    with Client(auth=("k", "s"), config=Config(max_retries=4)) as client:
        adapter: Any = client.session.get_adapter("https://api.mailjet.com")
        assert adapter.max_retries.total == 4

        seen_totals: list[int] = []

        def _fake_request(**_kwargs: Any) -> Any:
            seen_totals.append(adapter.max_retries.total)
            assert adapter.max_retries is _ZERO_RETRY
            return SimpleNamespace(status_code=200, headers={})

        with patch.object(client.session, "request", side_effect=_fake_request):
            client._execute_request(
                "POST",
                "https://api.mailjet.com/v3/REST/send",
                {},
                io.BytesIO(b"hello"),
                None,
                10,
            )

        assert seen_totals == [0]
        assert adapter.max_retries.total == 4
        assert _DISABLE_ADAPTER_RETRIES.get() is False


def test_tr2_closed_client_guards_sync_and_async() -> None:
    """TR-2: Closed sync client raises RuntimeError in _execute_request and sets trust_env=False."""
    client = Client(auth=("k", "s"))
    client.close()
    assert client.session.trust_env is False
    with pytest.raises(RuntimeError, match="client has been closed"):
        client._execute_request("GET", "https://api.mailjet.com/v3/REST/contact", {}, None, None, 10)

    if HAS_HTTPX2:
        async_client = AsyncClient(auth=("k", "s"))
        asyncio.run(async_client.aclose())
        assert async_client.session.is_closed is True


def test_tr3_reset_stream_pointers_fail_fast_and_async_reader() -> None:
    """TR-3: reset_stream_pointers fails fast on snapshotted closed/errored streams; async read is awaited."""
    from mailjet_rest.utils.retry import reset_stream_pointers, snapshot_stream_offsets

    buf = io.BytesIO(b"abcdef")
    buf.seek(2)
    offsets = snapshot_stream_offsets(buf, None)
    assert offsets == {id(buf): 2}
    buf.close()
    with pytest.raises(ValueError, match="closed stream"):
        reset_stream_pointers(buf, None, offsets)

    class _FailSeek:
        closed = False

        def seek(self, _pos: int) -> None:
            raise OSError("seek failed")

    fail_stream = _FailSeek()
    with pytest.raises(OSError, match="seek failed"):
        reset_stream_pointers(fail_stream, None, {id(fail_stream): 0})

    if HAS_HTTPX2:

        class _AsyncReader:
            async def read(self) -> bytes:
                return b"async-body"

        async_client = AsyncClient(auth=("k", "s"))
        captured_content: list[Any] = []

        async def _fake_async_request(**req_kwargs: Any) -> Any:
            captured_content.append(req_kwargs.get("content"))
            return SimpleNamespace(status_code=200, headers={})

        async def _run() -> None:
            with patch.object(async_client.session, "request", side_effect=_fake_async_request):
                await async_client._execute_request(
                    "POST",
                    "https://api.mailjet.com/v3/REST/contact",
                    {},
                    _AsyncReader(),
                    None,
                    10,
                )
            await async_client.aclose()

        asyncio.run(_run())
        assert captured_content == [b"async-body"]


def test_tr4_tr6_config_validation_kwargs_and_finalizer_hardening() -> None:
    """TR-4/TR-6: Bool validation, kwargs preservation with Config, and finalizer disarming."""
    import mailjet_rest.client as client_mod

    with pytest.raises(TypeError, match="dry_run must be a bool"):
        Config(dry_run="false")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="enable_security_audit must be a bool"):
        Config(enable_security_audit="true")  # type: ignore[arg-type]

    base_cfg = Config(max_retries=2)
    with Client(auth=("k", "s"), config=base_cfg, user_agent="MyApp/1.0", max_retries=5) as client:
        assert client.config.user_agent == "MyApp/1.0"
        assert client.config.max_retries == 5
        assert base_cfg.max_retries == 2

    c_fin = Client(auth=("k", "s"), config=Config(warn_unclosed=True))
    _ = c_fin.session
    assert c_fin._finalizer is not None
    c_fin.session = None
    assert c_fin._finalizer is None
    c_fin.close()

    class _ClosedSess:
        is_closed = True

    closed_async_sess = _ClosedSess()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        getattr(client_mod, "_emit_unclosed_warning")([True], "should not warn", weakref.ref(closed_async_sess))
    assert not caught


def test_httpx_compat_full_branch_coverage(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cover _probe_httpx2, get_httpx2, require_httpx2, and PEP 562 __getattr__ branches."""
    import importlib
    import importlib.util
    import sys

    compat = sys.modules["mailjet_rest._httpx_compat"]

    monkeypatch.setitem(sys.modules, "httpx2", object())
    assert compat._probe_httpx2() is True
    monkeypatch.setitem(sys.modules, "httpx2", None)
    assert compat._probe_httpx2() is False

    monkeypatch.delitem(sys.modules, "httpx2", raising=False)
    monkeypatch.setattr(importlib.util, "find_spec", lambda _name: object())
    assert compat._probe_httpx2() is True

    def _raise_val(_name: str) -> object:
        raise ValueError("corrupt spec")

    monkeypatch.setattr(importlib.util, "find_spec", _raise_val)
    assert compat._probe_httpx2() is False

    fake_mod = object()
    monkeypatch.setattr(compat, "_httpx2_cache", [])
    monkeypatch.setattr(importlib, "import_module", lambda _name: fake_mod)
    assert compat.require_httpx2() is fake_mod
    assert compat.require_httpx2() is fake_mod
    assert compat.__getattr__("httpx") is fake_mod

    def _raise_imp(_name: str) -> object:
        raise ImportError("missing httpx2")

    monkeypatch.setattr(compat, "_httpx2_cache", [])
    monkeypatch.setattr(importlib, "import_module", _raise_imp)
    assert compat.get_httpx2() is None

    monkeypatch.setattr(compat, "HAS_HTTPX2", True)
    with pytest.raises(ImportError, match="httpx2>=2.7.0") as exc_with_cause:
        compat.require_httpx2()
    assert exc_with_cause.value.__cause__ is not None

    monkeypatch.setattr(compat, "HAS_HTTPX2", False)
    with pytest.raises(ImportError, match="httpx2>=2.7.0") as exc_no_cause:
        compat.require_httpx2()
    assert exc_no_cause.value.__cause__ is None

    with pytest.raises(AttributeError, match="has no attribute"):
        compat.__getattr__("unknown_attr")
