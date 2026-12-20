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


_RECOVERABLE_GROUP_ERRORS = [
    NotImplementedError("Getting implemented groups requires OpenSSL 3.5 or later."),
    ssl.SSLError("unrecognized group"),
    OSError("openssl error"),
    ValueError("invalid group"),
    AttributeError("missing group api"),
    TypeError("bad group signature"),
]


@pytest.mark.parametrize("allow_256bit_ecc", [True, False])
def test_configure_tls_groups_get_not_implemented_and_set_ssl_error(
    allow_256bit_ecc: bool,
) -> None:
    """Issue #212: OpenSSL < 3.5 NotImplementedError + set_groups SSLError falls back to defaults."""
    from mailjet_rest.utils.transport_security import _configure_tls_groups

    expected_candidates = PREFERRED_TLS_GROUPS_DEFAULT if allow_256bit_ecc else PREFERRED_TLS_GROUPS_STRICT
    seen_set_calls: list[str] = []

    class _OpenSSL30DummyCtx:
        def get_groups(self, *, include_aliases: bool = False) -> list[str]:
            _ = include_aliases
            msg = "Getting implemented groups requires OpenSSL 3.5 or later."
            raise NotImplementedError(msg)

        def set_groups(self, value: str, /) -> None:
            seen_set_calls.append(value)
            msg = "[SSL] unrecognized group"
            raise ssl.SSLError(msg)

    assert _configure_tls_groups(_OpenSSL30DummyCtx(), allow_256bit_ecc=allow_256bit_ecc) == ()  # type: ignore[arg-type]
    assert seen_set_calls == [":".join(expected_candidates)]


@pytest.mark.parametrize("allow_256bit_ecc", [True, False])
def test_configure_tls_groups_get_not_implemented_and_set_succeeds(
    allow_256bit_ecc: bool,
) -> None:
    """When get_groups() raises NotImplementedError but set_groups() succeeds, candidates are applied."""
    from mailjet_rest.utils.transport_security import _configure_tls_groups

    expected_candidates = PREFERRED_TLS_GROUPS_DEFAULT if allow_256bit_ecc else PREFERRED_TLS_GROUPS_STRICT

    class _WriteOnlyGroupsCtx:
        def __init__(self) -> None:
            self.applied: str | None = None

        def get_groups(self, *, include_aliases: bool = False) -> list[str]:
            _ = include_aliases
            msg = "Getting implemented groups requires OpenSSL 3.5 or later."
            raise NotImplementedError(msg)

        def set_groups(self, value: str, /) -> None:
            self.applied = value

    ctx = _WriteOnlyGroupsCtx()
    result = _configure_tls_groups(ctx, allow_256bit_ecc=allow_256bit_ecc)  # type: ignore[arg-type]
    assert result == expected_candidates
    assert ctx.applied == ":".join(expected_candidates)


@pytest.mark.parametrize("error", _RECOVERABLE_GROUP_ERRORS)
def test_configure_tls_groups_suppresses_recoverable_get_groups_errors(error: Exception) -> None:
    """Recoverable capability errors from get_groups() fall through cleanly to set_groups()."""
    from mailjet_rest.utils.transport_security import _configure_tls_groups

    class _FailingGetCtx:
        def __init__(self) -> None:
            self.applied: str | None = None

        def get_groups(self) -> list[str]:
            raise error

        def set_groups(self, value: str) -> None:
            self.applied = value

    ctx = _FailingGetCtx()
    assert _configure_tls_groups(ctx, allow_256bit_ecc=True) == PREFERRED_TLS_GROUPS_DEFAULT  # type: ignore[arg-type]
    assert ctx.applied == ":".join(PREFERRED_TLS_GROUPS_DEFAULT)


@pytest.mark.parametrize("error", _RECOVERABLE_GROUP_ERRORS)
@pytest.mark.parametrize("available_groups", [["X25519", "prime256v1"], None])
def test_configure_tls_groups_suppresses_recoverable_set_groups_errors(
    error: Exception,
    available_groups: list[str] | None,
) -> None:
    """Recoverable capability errors from set_groups() return () in both filtered and fallback branches."""
    from mailjet_rest.utils.transport_security import _configure_tls_groups

    class _FailingSetCtx:
        def get_groups(self) -> list[str]:
            if available_groups is None:
                msg = "Getting implemented groups requires OpenSSL 3.5 or later."
                raise NotImplementedError(msg)
            return available_groups

        def set_groups(self, value: str) -> None:
            _ = value
            raise error

    assert _configure_tls_groups(_FailingSetCtx(), allow_256bit_ecc=True) == ()  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "weird_payload",
    [
        (),
        [],
        None,
        42,
        "X25519",
    ],
)
def test_configure_tls_groups_handles_empty_and_non_collection_get_groups(
    weird_payload: object,
) -> None:
    """Empty or unexpected get_groups() payloads fall through cleanly to set_groups(candidates)."""
    from mailjet_rest.utils.transport_security import _configure_tls_groups

    class _WeirdGetCtx:
        def __init__(self) -> None:
            self.applied: str | None = None

        def get_groups(self) -> object:
            return weird_payload

        def set_groups(self, value: str) -> None:
            self.applied = value

    ctx = _WeirdGetCtx()
    assert _configure_tls_groups(ctx, allow_256bit_ecc=True) == PREFERRED_TLS_GROUPS_DEFAULT  # type: ignore[arg-type]
    assert ctx.applied == ":".join(PREFERRED_TLS_GROUPS_DEFAULT)


def test_configure_tls_groups_handles_generator_payload() -> None:
    """Generator payloads from get_groups() are safely ignored instead of failing or exhausting unexpectedly."""
    from mailjet_rest.utils.transport_security import _configure_tls_groups

    class _GeneratorGetCtx:
        def __init__(self) -> None:
            self.applied: str | None = None

        def get_groups(self) -> object:
            return (g for g in ("X25519",))

        def set_groups(self, value: str) -> None:
            self.applied = value

    ctx = _GeneratorGetCtx()
    assert _configure_tls_groups(ctx, allow_256bit_ecc=True) == PREFERRED_TLS_GROUPS_DEFAULT  # type: ignore[arg-type]
    assert ctx.applied == ":".join(PREFERRED_TLS_GROUPS_DEFAULT)


def test_new_secure_ssl_context_strict_env_preserves_invariants_on_not_implemented(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MAILJET_TLS_STRICT_PQC=1 with NotImplementedError still enforces TLS 1.2+, CERT_REQUIRED, and OP_NO_COMPRESSION."""
    from mailjet_rest.utils.transport_security import _new_secure_ssl_context

    class _OpenSSL30SSLContext(ssl.SSLContext):
        def get_groups(self) -> list[str]:
            msg = "Getting implemented groups requires OpenSSL 3.5 or later."
            raise NotImplementedError(msg)

        def set_groups(self, groups: str) -> None:
            _ = groups
            msg = "unsupported group"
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

    monkeypatch.setenv("MAILJET_TLS_STRICT_PQC", "1")
    monkeypatch.setattr(ssl, "create_default_context", _fake_create_default_context)
    ctx = _new_secure_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    op_no_comp = getattr(ssl, "OP_NO_COMPRESSION", 0)
    if op_no_comp:
        assert (ctx.options & op_no_comp) == op_no_comp


@pytest.mark.parametrize("failing_method", ["get_groups", "set_groups"])
def test_configure_tls_groups_does_not_swallow_unrelated_runtime_error(
    failing_method: str,
) -> None:
    """Catching NotImplementedError must not mask unrelated RuntimeError failures."""
    from mailjet_rest.utils.transport_security import _configure_tls_groups

    class _RuntimeErrorCtx:
        def get_groups(self, *, include_aliases: bool = False) -> list[str]:
            _ = include_aliases
            if failing_method == "get_groups":
                msg = "unexpected internal failure"
                raise RuntimeError(msg)
            return ["X25519"]

        def set_groups(self, value: str, /) -> None:
            _ = value
            if failing_method == "set_groups":
                msg = "unexpected internal failure"
                raise RuntimeError(msg)

    with pytest.raises(RuntimeError, match="unexpected internal failure"):
        _configure_tls_groups(_RuntimeErrorCtx(), allow_256bit_ecc=True)  # type: ignore[arg-type]
