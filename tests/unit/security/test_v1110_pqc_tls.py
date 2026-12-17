"""Unit tests for CNSA 2.0 / PQC / P-384 TLS context configuration in transport_security."""

from __future__ import annotations

import ssl
import warnings
from types import SimpleNamespace

import pytest

from mailjet_rest.utils.transport_security import (
    PREFERRED_TLS_GROUPS_DEFAULT,
    PREFERRED_TLS_GROUPS_STRICT,
    SecureHTTPAdapter,
    _cached_ssl_context,
    create_tls_context,
    validate_ssl_context,
)


def test_create_tls_context_cnsa_pqc_groups_and_strict_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """create_tls_context configures TLS 1.2+, ML-KEM/P-384 groups, and honors MAILJET_TLS_STRICT_PQC=1."""
    assert "SecP384r1MLKEM1024" in PREFERRED_TLS_GROUPS_DEFAULT
    assert "secp384r1" in PREFERRED_TLS_GROUPS_DEFAULT
    assert "prime256v1" in PREFERRED_TLS_GROUPS_DEFAULT

    assert "SecP384r1MLKEM1024" in PREFERRED_TLS_GROUPS_STRICT
    assert "secp384r1" in PREFERRED_TLS_GROUPS_STRICT
    assert "prime256v1" not in PREFERRED_TLS_GROUPS_STRICT
    assert "X25519" not in PREFERRED_TLS_GROUPS_STRICT

    monkeypatch.delenv("MAILJET_TLS_STRICT_PQC", raising=False)
    ctx_default = create_tls_context()
    assert isinstance(ctx_default, ssl.SSLContext)
    assert ctx_default.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx_default.verify_mode == ssl.CERT_REQUIRED
    assert ctx_default.check_hostname is True
    assert ctx_default is create_tls_context()

    monkeypatch.setenv("MAILJET_TLS_STRICT_PQC", "1")
    ctx_strict = create_tls_context()
    assert isinstance(ctx_strict, ssl.SSLContext)
    assert ctx_strict.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx_strict is not ctx_default
    assert ctx_strict is create_tls_context()


def test_configure_pqc_tls_groups_branches() -> None:
    """_configure_tls_groups filters against get_groups, falls back when absent, and handles SSLError."""
    from mailjet_rest.utils.transport_security import _configure_tls_groups

    class _DummyCtx:
        def __init__(self, groups: tuple[str, ...] | None, *, fail_set: bool = False) -> None:
            self._groups = groups
            self._fail_set = fail_set
            self.applied: str | None = None

        def get_groups(self) -> tuple[str, ...] | None:
            return self._groups

        def set_groups(self, value: str) -> None:
            if self._fail_set:
                raise ssl.SSLError("unsupported group")
            self.applied = value

    ctx_filtered = _DummyCtx(("secp384r1", "prime256v1"))
    assert _configure_tls_groups(ctx_filtered, allow_256bit_ecc=False) == ("secp384r1",)  # type: ignore[arg-type]
    assert ctx_filtered.applied == "secp384r1"

    ctx_none_matching = _DummyCtx(("unknown_curve",))
    assert _configure_tls_groups(ctx_none_matching, allow_256bit_ecc=True) == ()  # type: ignore[arg-type]

    ctx_fail_filtered = _DummyCtx(("secp384r1",), fail_set=True)
    assert _configure_tls_groups(ctx_fail_filtered, allow_256bit_ecc=True) == ()  # type: ignore[arg-type]

    ctx_no_get = _DummyCtx(None)
    applied_default = _configure_tls_groups(ctx_no_get, allow_256bit_ecc=True)  # type: ignore[arg-type]
    assert applied_default == PREFERRED_TLS_GROUPS_DEFAULT
    assert ctx_no_get.applied == ":".join(PREFERRED_TLS_GROUPS_DEFAULT)

    ctx_fail_unfiltered = _DummyCtx(None, fail_set=True)
    assert _configure_tls_groups(ctx_fail_unfiltered, allow_256bit_ecc=False) == ()  # type: ignore[arg-type]


@pytest.mark.parametrize("set_groups_fails", [True, False])
def test_tls_groups_when_get_groups_is_not_implemented(
    monkeypatch: pytest.MonkeyPatch,
    *,
    set_groups_fails: bool,
) -> None:
    """Python 3.15+ on OpenSSL < 3.5 has get_groups, but calling it raises NotImplementedError (#212)."""
    applied: list[str] = []

    def get_groups(_self: ssl.SSLContext, *, include_aliases: bool = False) -> list[str]:
        raise NotImplementedError("Getting implemented groups requires OpenSSL 3.5 or later.")

    def set_groups(_self: ssl.SSLContext, groups: str, /) -> None:
        if set_groups_fails:
            raise ssl.SSLError("unrecognized group")
        applied.append(groups)

    monkeypatch.setattr(ssl.SSLContext, "get_groups", get_groups, raising=False)
    monkeypatch.setattr(ssl.SSLContext, "set_groups", set_groups, raising=False)
    monkeypatch.delenv("MAILJET_TLS_STRICT_PQC", raising=False)
    _cached_ssl_context.cache_clear()
    try:
        assert isinstance(create_tls_context(), ssl.SSLContext)
    finally:
        _cached_ssl_context.cache_clear()
    assert applied == ([] if set_groups_fails else [":".join(PREFERRED_TLS_GROUPS_DEFAULT)])


def test_ts1_ts2_ts3_cert_isolation_custom_ssl_context_and_tls_versions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TS-1/TS-2/TS-3: Isolate per-call cert SSLContext, preserve custom SSLContext, reject TLS < 1.2."""
    # TS-3: ssl.create_default_context() is accepted; TLS < 1.2 min/max is rejected
    default_ctx = ssl.create_default_context()
    assert validate_ssl_context(default_ctx) is default_ctx

    bad_min = ssl.create_default_context()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        bad_min.minimum_version = ssl.TLSVersion.TLSv1_1
    with pytest.raises(ValueError, match="TLS 1.2 or higher"):
        validate_ssl_context(bad_min)

    bad_max = ssl.create_default_context()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        bad_max.maximum_version = ssl.TLSVersion.TLSv1_1
    with pytest.raises(ValueError, match="TLS 1.2 or higher"):
        validate_ssl_context(bad_max)

    # TS-1: cert= produces an uncached SSLContext distinct from _cached_ssl_context
    adapter = SecureHTTPAdapter()
    cached_ctx = _cached_ssl_context(None, 0, 0)
    conn = SimpleNamespace(ssl_context=None, ca_certs=None, ca_cert_dir=None)
    monkeypatch.setattr("requests.adapters.HTTPAdapter.cert_verify", lambda *_args, **_kwargs: None)
    adapter.cert_verify(conn, "https://api.mailjet.com/v3/REST/contact", True, ("cert.pem", "key.pem"))
    assert conn.ssl_context is not None
    assert conn.ssl_context is not cached_ctx

    # TS-2: Custom ssl_context is preserved when verify=True and cert=None
    custom_ctx = create_tls_context()
    custom_adapter = SecureHTTPAdapter(ssl_context=custom_ctx)
    custom_conn = SimpleNamespace(ssl_context=None, ca_certs=None, ca_cert_dir=None)
    custom_adapter.cert_verify(custom_conn, "https://api.mailjet.com/v3/REST/contact", True, None)
    assert custom_conn.ssl_context is custom_ctx
