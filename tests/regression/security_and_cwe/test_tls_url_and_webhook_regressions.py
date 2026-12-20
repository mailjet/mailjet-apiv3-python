"""Regression tests for TLS CA verification paths, target URL validation, and webhook signatures."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
import ssl
import time
from types import SimpleNamespace

import pytest
import requests

from mailjet_rest.client import Client
from mailjet_rest.config import Config
from mailjet_rest.utils.guardrails import SecurityGuard
from mailjet_rest.utils.transport_security import (
    SecureHTTPAdapter,
    _cached_ssl_context,
    _cached_ssl_context_strict,
    _new_secure_ssl_context,
    build_httpx2_transport,
    create_tls_context,
    resolve_tls_verify,
)
from mailjet_rest.webhooks import verify_webhook_signature


@pytest.mark.parametrize(
    "bad_verify_path",
    [
        "~nonexistent_mailjet_user_99999/ca-bundle.pem",
        "~",
    ],
)
def test_resolve_tls_verify_unresolvable_tilde_raises_value_error(
    bad_verify_path: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ensure Path.expanduser() RuntimeError is converted into ValueError."""
    if bad_verify_path == "~":
        monkeypatch.delenv("HOME", raising=False)
        monkeypatch.delenv("USERPROFILE", raising=False)

    with pytest.raises(ValueError, match="Invalid CA bundle path|Custom CA bundle path"):
        Config(verify=bad_verify_path)

    with pytest.raises(ValueError, match="Invalid CA bundle path|Custom CA bundle path"):
        SecurityGuard.resolve_tls_verify(bad_verify_path)

    with pytest.raises(ValueError, match="Invalid CA bundle path|Custom CA bundle path"):
        resolve_tls_verify(bad_verify_path)


def test_fuzz_config_tilde_crash_replay() -> None:
    """Replay any saved Atheris crash units if present in the repository root."""
    crash_files = sorted(Path().glob("crash-*"))
    if not crash_files:
        pytest.skip("No crash artifacts present on disk.")

    atheris = pytest.importorskip("atheris")
    from tests.fuzz.clients.fuzz_config import TestOneInput

    for crash_file in crash_files:
        TestOneInput(crash_file.read_bytes())
    assert atheris is not None


@pytest.mark.parametrize("bad_secret", ["", "   ", "\t\n"])
def test_webhook_rejects_empty_or_whitespace_secret(bad_secret: str) -> None:
    """PR #179 #2: Empty or whitespace webhook secrets must fail closed with ValueError (CWE-321)."""
    payload = b'{"event":"sent"}'
    forged_digest = hmac.new(bad_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    with pytest.raises(ValueError, match="webhook_secret must be a non-empty string"):
        verify_webhook_signature(payload, forged_digest, bad_secret)


def test_webhook_signed_timestamp_binds_timestamp_to_mac() -> None:
    """PR #179 #2: signed_timestamp=True authenticates f'{timestamp_unix}.' + payload_bytes."""
    secret = "whsec_cycle2_secret"  # pragma: allowlist secret
    payload = b'{"event":"open","MessageID":7}'
    now_ts = int(time.time())
    signed_msg = f"{now_ts}.".encode("ascii") + payload
    digest = hmac.new(secret.encode("utf-8"), signed_msg, hashlib.sha256).hexdigest()

    assert (
        verify_webhook_signature(
            payload,
            digest,
            secret,
            timestamp_unix=now_ts,
            signed_timestamp=True,
        )
        is True
    )
    # Tampering with timestamp_unix within max_age_seconds must invalidate the MAC
    assert (
        verify_webhook_signature(
            payload,
            digest,
            secret,
            timestamp_unix=now_ts - 1,
            signed_timestamp=True,
        )
        is False
    )
    with pytest.raises(ValueError, match="timestamp_unix is required"):
        verify_webhook_signature(payload, digest, secret, signed_timestamp=True)


@pytest.mark.parametrize(
    "bad_api_url",
    [
        "https://api.mailjet.com#frag",
        "https://api.mailjet.com/#",
        "https://api.mailjet.com?a=1",
        "https://api.mailjet.com/?",
    ],
)
def test_config_api_url_rejects_query_and_fragment(bad_api_url: str) -> None:
    """PR #179 #9a: Base Config.api_url must reject query strings and fragments (including trailing bare '?' / '#')."""
    with pytest.raises(ValueError, match="fragments"):
        Config(api_url=bad_api_url)


def test_validate_target_url_rejects_fragment_allows_query() -> None:
    """PR #179 #9a: Target URLs must forbid '#' fragments while permitting '?' query parameters."""
    SecurityGuard.validate_target_url(
        "https://api.mailjet.com/v3/REST/contact?Limit=1",
        base_api_url="https://api.mailjet.com/",
    )
    with pytest.raises(ValueError, match="fragments"):
        SecurityGuard.validate_target_url(
            "https://api.mailjet.com/v3/REST/contact#frag",
            base_api_url="https://api.mailjet.com/",
        )


@pytest.mark.parametrize(
    "cleartext_remote_url",
    [
        "http://mailjet.com",
        "http://api.mailjet.com",
        "http://api.mailjet.com/",
        "http://api.us.mailjet.com/v3.1/send",
        "http://API.MAILJET.COM/v3/REST/contact",
    ],
)
def test_http_scheme_rejected_for_mailjet_domains_cwe319(cleartext_remote_url: str) -> None:
    """CWE-319: Unencrypted 'http://' must be rejected for mailjet.com and *.mailjet.com."""
    with pytest.raises(ValueError, match="CWE-319") as exc_cfg:
        Config(api_url=cleartext_remote_url)
    assert "CWE-319" in str(exc_cfg.value)
    with pytest.raises(ValueError, match="CWE-319"):
        SecurityGuard.validate_target_url(cleartext_remote_url, base_api_url="https://api.mailjet.com/")
    with Client(auth=("pub", "priv")) as client, pytest.raises(ValueError, match="CWE-319"):
        client.api_call(auth=("pub", "priv"), method="GET", url=cleartext_remote_url)


@pytest.mark.parametrize(
    "loopback_url",
    [
        "http://localhost:8080/",
        "http://127.0.0.1:8080/",
        "http://[::1]:8080/",
        "https://localhost:8443/",
        "https://127.0.0.1:8443/",
        "https://[::1]:8443/",
    ],
)
def test_http_and_https_allowed_for_loopback_hosts(loopback_url: str) -> None:
    """Loopback hosts ('localhost', '127.0.0.1', '::1') remain permitted over both http and https."""
    cfg = Config(api_url=loopback_url)
    assert cfg.api_url == loopback_url
    SecurityGuard.validate_target_url(f"{loopback_url}v3/REST/contact", base_api_url=loopback_url)


def test_issue_212_openssl_lt_35_get_groups_not_implemented_client_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #212: Python 3.15 + OpenSSL < 3.5 NotImplementedError from get_groups() must not crash requests."""
    calls: list[str] = []

    class _OpenSSL30SSLContext(ssl.SSLContext):
        """Simulate CPython 3.15 linked against OpenSSL < 3.5 (e.g., Ubuntu 24.04 OpenSSL 3.0.13)."""

        def get_groups(self, *, include_aliases: bool = False) -> list[str]:
            _ = include_aliases
            calls.append("get_groups")
            msg = "Getting implemented groups requires OpenSSL 3.5 or later."
            raise NotImplementedError(msg)

        def set_groups(self, groups: str, /) -> None:
            _ = groups
            calls.append("set_groups")
            msg = "[SSL] failed to set groups"
            raise ssl.SSLError(msg)

    def _fake_create_default_context(
        purpose: ssl.Purpose = ssl.Purpose.SERVER_AUTH,
        *,
        cafile: str | None = None,
        capath: str | None = None,
        cadata: str | bytes | None = None,
    ) -> ssl.SSLContext:
        ctx = _OpenSSL30SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = purpose == ssl.Purpose.SERVER_AUTH
        ctx.verify_mode = ssl.CERT_REQUIRED if purpose == ssl.Purpose.SERVER_AUTH else ssl.CERT_NONE
        if cafile or capath or cadata:
            ctx.load_verify_locations(cafile=cafile, capath=capath, cadata=cadata)
        return ctx

    def _fake_send(
        self: requests.adapters.HTTPAdapter,
        request: requests.PreparedRequest,
        **_kwargs: object,
    ) -> requests.Response:
        _ = self
        response = requests.Response()
        response.status_code = 200
        response.url = request.url or "https://api.mailjet.com/v3/REST/contact/1"
        response.headers["Content-Type"] = "application/json"
        response._content = b'{"Count": 1, "Total": 1, "Data": [{"ID": 1}]}'
        response.request = request
        return response

    monkeypatch.setattr(ssl, "create_default_context", _fake_create_default_context)
    monkeypatch.setattr(SecureHTTPAdapter, "send", _fake_send)
    _cached_ssl_context.cache_clear()
    _cached_ssl_context_strict.cache_clear()
    try:
        with Client(auth=("key", "secret")) as client:
            res = client.contact.get(id=1)
        assert res.status_code == 200
        assert res.json()["Data"] == [{"ID": 1}]
        assert calls == ["get_groups", "set_groups"]

        ctx = _new_secure_ssl_context()
        assert isinstance(ctx, _OpenSSL30SSLContext)
        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname is True
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
        op_no_comp = getattr(ssl, "OP_NO_COMPRESSION", 0)
        if op_no_comp:
            assert (ctx.options & op_no_comp) == op_no_comp

        # Verify async transport path (httpx2) also succeeds on OpenSSL < 3.5.
        captured: dict[str, object] = {}
        fake_httpx2 = SimpleNamespace(
            Limits=lambda **kw: kw,
            AsyncHTTPTransport=lambda **kw: captured.setdefault("transport", kw),
        )
        build_httpx2_transport(fake_httpx2, True, pool_connections=5, pool_maxsize=10)
        transport_kw = captured["transport"]
        assert isinstance(transport_kw, dict)
        assert isinstance(transport_kw["verify"], _OpenSSL30SSLContext)
    finally:
        _cached_ssl_context.cache_clear()
        _cached_ssl_context_strict.cache_clear()


@pytest.mark.parametrize("set_groups_fails", [True, False])
def test_issue_212_real_create_default_context_with_ssl_context_methods(
    monkeypatch: pytest.MonkeyPatch,
    *,
    set_groups_fails: bool,
) -> None:
    """Verify unmocked ssl.create_default_context() with Python 3.15 get_groups/set_groups signatures."""
    calls: list[str] = []

    def _get_groups(_self: ssl.SSLContext, *, include_aliases: bool = False) -> list[str]:
        _ = include_aliases
        calls.append("get_groups")
        msg = "Getting implemented groups requires OpenSSL 3.5 or later."
        raise NotImplementedError(msg)

    def _set_groups(_self: ssl.SSLContext, groups: str, /) -> None:
        _ = groups
        calls.append("set_groups")
        if set_groups_fails:
            msg = "unrecognized group"
            raise ssl.SSLError(msg)

    monkeypatch.setattr(ssl.SSLContext, "get_groups", _get_groups, raising=False)
    monkeypatch.setattr(ssl.SSLContext, "set_groups", _set_groups, raising=False)
    monkeypatch.delenv("MAILJET_TLS_STRICT_PQC", raising=False)
    _cached_ssl_context.cache_clear()
    _cached_ssl_context_strict.cache_clear()
    try:
        ctx = create_tls_context()
        assert isinstance(ctx, ssl.SSLContext)
        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname is True
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    finally:
        _cached_ssl_context.cache_clear()
        _cached_ssl_context_strict.cache_clear()
    assert calls == ["get_groups", "set_groups"]
