"""Unit tests for CNSA 2.0 / PQC / P-384 TLS context configuration in transport_security."""

from __future__ import annotations

import ssl

import pytest

from mailjet_rest.utils.transport_security import (
    PREFERRED_TLS_GROUPS_DEFAULT,
    PREFERRED_TLS_GROUPS_STRICT,
    create_tls_context,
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
