"""Unit tests for mailjet_rest.webhooks HMAC-SHA256 verification and replay protection."""

from __future__ import annotations

import hashlib
import hmac
import time
from unittest.mock import patch

import pytest

from mailjet_rest.webhooks import (
    MAX_WEBHOOK_PAYLOAD_BYTES,
    WebhookEvent,
    WebhookVerificationError,
    parse_webhook_batch,
    parse_webhook_event,
    verify_webhook_payload,
    verify_webhook_signature,
)


def test_verify_webhook_signature_valid_replay_and_edge_cases() -> None:
    """verify_webhook_signature enforces constant-time HMAC-SHA256 digests and replay windows."""
    secret = "whsec_test_secret_123"  # pragma: allowlist secret
    payload = b'{"event":"sent","MessageID":42}'
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()

    now_ts = int(time.time())
    assert verify_webhook_signature(payload, digest, secret) is True
    assert verify_webhook_signature(payload, f"  SHA256={digest.upper()}  ", secret, timestamp_unix=now_ts) is True
    assert verify_webhook_signature(payload, digest, secret, timestamp_unix=now_ts - 299, max_age_seconds=300) is True

    # Tampered payload, secret, or signature fails closed
    assert verify_webhook_signature(b'{"event":"open"}', digest, secret) is False
    assert verify_webhook_signature(payload, digest, "wrong_secret") is False  # pragma: allowlist secret
    assert verify_webhook_signature(payload, "0" * 64, secret) is False
    assert verify_webhook_signature(payload, "", secret) is False

    # Replay window rejection (both old past timestamps and far-future clock skew)
    assert verify_webhook_signature(payload, digest, secret, timestamp_unix=now_ts - 301, max_age_seconds=300) is False
    assert verify_webhook_signature(payload, digest, secret, timestamp_unix=now_ts + 301, max_age_seconds=300) is False

    # Non-ASCII signature headers and lone UTF-16 surrogates fail closed without raising
    assert verify_webhook_signature(payload, "ключ_не_ascii", secret) is False
    assert verify_webhook_signature(payload, "\ud800", secret) is False
    assert verify_webhook_signature(payload, digest, "bad_\ud800_secret") is False  # pragma: allowlist secret

    # Boundary argument validation
    with pytest.raises(TypeError, match="payload_bytes must be bytes"):
        verify_webhook_signature("not-bytes", digest, secret)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="signature_header must be str"):
        verify_webhook_signature(payload, 123, secret)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="webhook_secret must be str"):
        verify_webhook_signature(payload, digest, 456)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_age_seconds must be a non-negative integer"):
        verify_webhook_signature(payload, digest, secret, max_age_seconds=-1)
    with pytest.raises(ValueError, match="max_age_seconds must be a non-negative integer"):
        verify_webhook_signature(payload, digest, secret, max_age_seconds=True)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="timestamp_unix must be int or None"):
        verify_webhook_signature(payload, digest, secret, timestamp_unix=True)  # type: ignore[arg-type]


def _sign_hex(secret: str, payload: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def test_webhooks_exact_boundaries_defaults_and_error_messages() -> None:
    """Kill surviving mutants in mailjet_rest.webhooks.verify_webhook_signature."""
    payload = b'{"event":"open"}'
    secret = "whsec_mut_test"  # pragma: allowlist secret
    sig = _sign_hex(secret, payload)

    with patch("mailjet_rest.webhooks.time.time", return_value=1000.0):
        # Default max_age_seconds=300: delta == 300 passes, delta == 301 fails
        assert verify_webhook_signature(payload, sig, secret, timestamp_unix=700) is True
        assert verify_webhook_signature(payload, sig, secret, timestamp_unix=699) is False
        # max_age_seconds=0: delta == 0 passes, delta == 1 fails
        assert verify_webhook_signature(payload, sig, secret, timestamp_unix=1000, max_age_seconds=0) is True
        assert verify_webhook_signature(payload, sig, secret, timestamp_unix=999, max_age_seconds=0) is False

    with pytest.raises(TypeError) as e_payload:
        verify_webhook_signature("not-bytes", sig, secret)  # type: ignore[arg-type]
    assert str(e_payload.value) == "payload_bytes must be bytes, got str."

    with pytest.raises(TypeError) as e_sig:
        verify_webhook_signature(payload, 123, secret)  # type: ignore[arg-type]
    assert str(e_sig.value) == "signature_header must be str, got int."

    with pytest.raises(TypeError) as e_secret:
        verify_webhook_signature(payload, sig, 123)  # type: ignore[arg-type]
    assert str(e_secret.value) == "webhook_secret must be str, got int."

    with pytest.raises(ValueError) as e_age:
        verify_webhook_signature(payload, sig, secret, max_age_seconds=-1)
    assert str(e_age.value) == "max_age_seconds must be a non-negative integer."

    with pytest.raises(TypeError) as e_ts:
        verify_webhook_signature(payload, sig, secret, timestamp_unix="1000")  # type: ignore[arg-type]
    assert str(e_ts.value) == "timestamp_unix must be int or None, got str."


def test_verify_webhook_signature_empty_whitespace_secret_and_replay_arg_guards() -> None:
    """Validate empty/whitespace webhook_secret and replay-argument TypeError/ValueError branches."""
    payload = b'{"event":"bounce"}'
    secret = "whsec_guard_test"  # pragma: allowlist secret
    sig = _sign_hex(secret, payload)

    for bad_secret in ("", "   \t\n  "):  # pragma: allowlist secret
        with pytest.raises(ValueError, match=r"^webhook_secret must be a non-empty string\.$"):
            verify_webhook_signature(payload, sig, bad_secret)

    with pytest.raises(TypeError, match=r"^signed_timestamp must be bool, got int\.$"):
        verify_webhook_signature(payload, sig, secret, signed_timestamp=1)  # type: ignore[arg-type]

    with pytest.raises(TypeError, match=r"^signed_timestamp must be bool, got str\.$"):
        verify_webhook_signature(payload, sig, secret, signed_timestamp="true")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match=r"^timestamp_unix is required when signed_timestamp=True\.$"):
        verify_webhook_signature(payload, sig, secret, signed_timestamp=True)

    with pytest.raises(ValueError, match=r"^max_age_seconds must be a non-negative integer\.$"):
        verify_webhook_signature(payload, sig, secret, max_age_seconds=False)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match=r"^max_age_seconds must be a non-negative integer\.$"):
        verify_webhook_signature(payload, sig, secret, max_age_seconds="300")  # type: ignore[arg-type]

    with pytest.raises(TypeError, match=r"^timestamp_unix must be int or None, got bool\.$"):
        verify_webhook_signature(payload, sig, secret, timestamp_unix=False)  # type: ignore[arg-type]

    with pytest.raises(TypeError, match=r"^timestamp_unix must be int or None, got float\.$"):
        verify_webhook_signature(payload, sig, secret, timestamp_unix=12.5)  # type: ignore[arg-type]


def test_verify_webhook_signature_signed_timestamp_and_encoding_boundaries() -> None:
    """Cover signed_timestamp=True MAC formatting, zero-age future skew, empty payload, and UTF-8 secrets."""
    payload = b'{"event":"click","MessageID":77}'
    secret = "whsec_signed_ts_test_ключ"  # pragma: allowlist secret
    ts = 1000
    signed_input = f"{ts}.".encode("ascii") + payload
    ts_sig = _sign_hex(secret, signed_input)
    raw_sig = _sign_hex(secret, payload)

    with patch("mailjet_rest.webhooks.time.time", return_value=1000.0):
        assert verify_webhook_signature(payload, ts_sig, secret, timestamp_unix=ts, signed_timestamp=True) is True
        assert (
            verify_webhook_signature(
                payload,
                f" sha256={ts_sig.upper()} ",
                secret,
                timestamp_unix=ts,
                signed_timestamp=True,
            )
            is True
        )
        # Raw payload MAC without timestamp prefix must fail when signed_timestamp=True
        assert verify_webhook_signature(payload, raw_sig, secret, timestamp_unix=ts, signed_timestamp=True) is False
        # Mismatched timestamp within replay window must fail HMAC check
        assert verify_webhook_signature(payload, ts_sig, secret, timestamp_unix=ts + 1, signed_timestamp=True) is False
        # max_age_seconds=0 rejects both future (+1) and past (-1) clock skew
        assert (
            verify_webhook_signature(
                payload,
                ts_sig,
                secret,
                timestamp_unix=ts + 1,
                max_age_seconds=0,
                signed_timestamp=True,
            )
            is False
        )
        assert (
            verify_webhook_signature(
                payload,
                ts_sig,
                secret,
                timestamp_unix=ts - 1,
                max_age_seconds=0,
                signed_timestamp=True,
            )
            is False
        )
        # Replay window expired before HMAC computation
        assert (
            verify_webhook_signature(
                payload,
                ts_sig,
                secret,
                timestamp_unix=600,
                max_age_seconds=300,
                signed_timestamp=True,
            )
            is False
        )

    # Empty payload bytes verify cleanly when signed properly
    empty_sig = _sign_hex(secret, b"")
    assert verify_webhook_signature(b"", empty_sig, secret) is True
    # Lone UTF-16 surrogates fail closed even after prefix stripping
    assert verify_webhook_signature(payload, "sha256=\udfff", secret) is False
    assert verify_webhook_signature(payload, raw_sig, "sec_\udcff") is False  # pragma: allowlist secret


def test_verify_webhook_payload_and_parse_event_and_batch() -> None:
    """verify_webhook_payload, parse_webhook_event, and parse_webhook_batch handle headers, batches, and errors."""
    secret = "whsec_payload_test"  # pragma: allowlist secret
    now_ts = int(time.time())
    single_bytes = b'{"event":"sent","MessageID":101,"time":1700000000}'
    single_sig = _sign_hex(secret, single_bytes)
    signed_ts_sig = _sign_hex(secret, f"{now_ts}.".encode("ascii") + single_bytes)

    assert (
        verify_webhook_payload(
            single_bytes,
            secret,
            headers={
                "x-mailjet-signature": f"sha256={signed_ts_sig}",
                "X-Mailjet-Timestamp": str(now_ts),
            },
            signed_timestamp=True,
        )
        is True
    )
    assert verify_webhook_payload(single_bytes.decode("utf-8"), secret, signature=single_sig) is True
    assert verify_webhook_payload(single_bytes, secret, headers={}) is False
    assert (
        verify_webhook_payload(
            single_bytes,
            secret,
            headers={"X-Mailjet-Signature": signed_ts_sig, "X-Mailjet-Timestamp": "not-int"},
            signed_timestamp=True,
        )
        is False
    )
    assert verify_webhook_payload(b"x" * (MAX_WEBHOOK_PAYLOAD_BYTES + 1), secret, signature=single_sig) is False

    ev = parse_webhook_event(
        single_bytes,
        secret,
        headers={"X-Mailjet-Signature": single_sig},
    )
    assert ev["event"] == "sent"
    assert ev["MessageID"] == 101

    # Single-element array is accepted by parse_webhook_event
    arr_single = b'[{"event":"open","MessageID":102}]'
    assert parse_webhook_event(arr_single, secret, signature=_sign_hex(secret, arr_single))["MessageID"] == 102

    # Multi-element batch is rejected by parse_webhook_event, accepted by parse_webhook_batch
    batch_bytes = b'[{"event":"sent","MessageID":1},{"event":"bounce","MessageID":2}]'
    batch_sig = _sign_hex(secret, batch_bytes)
    with pytest.raises(WebhookVerificationError, match="Expected a single webhook event"):
        parse_webhook_event(batch_bytes, secret, signature=batch_sig)

    batch = parse_webhook_batch(batch_bytes, secret, signature=batch_sig)
    assert [item["MessageID"] for item in batch] == [1, 2]
    assert len(parse_webhook_batch({"event": "click"})) == 1

    # Invalid signature, invalid JSON, or missing 'event' raises WebhookVerificationError
    with pytest.raises(WebhookVerificationError, match="verification failed"):
        parse_webhook_event(single_bytes, secret, signature="0" * 64)
    with pytest.raises(WebhookVerificationError, match="Raw payload bytes or str"):
        parse_webhook_event({"event": "sent"}, secret)
    with pytest.raises(WebhookVerificationError, match="not valid JSON"):
        parse_webhook_event(b"{not-json")
    with pytest.raises(WebhookVerificationError, match="missing a valid 'event'"):
        parse_webhook_event({"MessageID": 1})
    with pytest.raises(WebhookVerificationError, match="'time' field must be an integer"):
        parse_webhook_event({"event": "sent", "time": True})


def test_webhook_event_from_dict_and_payload_decode_errors() -> None:
    """Cover WebhookEvent.from_dict and strict payload/UTF-8/JSON/type error branches."""
    ev_obj = WebhookEvent.from_dict({"event": "sent", "time": 1700000000, "email": "u@example.com", "MessageID": 42})
    assert ev_obj.event == "sent"
    assert ev_obj.time == 1700000000
    assert ev_obj.email == "u@example.com"
    assert ev_obj.message_id == 42

    secret = "whsec_edge"  # pragma: allowlist secret
    now_ts = int(time.time())
    edge_payload = b'{"event":"sent"}'
    edge_ts_sig = _sign_hex(secret, f"{now_ts}.".encode("ascii") + edge_payload)
    assert (
        verify_webhook_payload(
            edge_payload,
            secret,
            headers={"X-Mailjet-Signature": edge_ts_sig, "X-Mailjet-Timestamp": f"  {now_ts}  "},
            signed_timestamp=True,
        )
        is True
    )
    assert (
        verify_webhook_payload(
            edge_payload,
            secret,
            headers={"X-Mailjet-Signature": edge_ts_sig, "X-Mailjet-Timestamp": "   "},
            signed_timestamp=True,
        )
        is False
    )

    with pytest.raises(WebhookVerificationError, match="surrogates"):
        parse_webhook_event("\ud800")
    with pytest.raises(WebhookVerificationError, match="must be bytes or str"):
        parse_webhook_event(123)  # type: ignore[arg-type]
    with pytest.raises(WebhookVerificationError, match="valid UTF-8"):
        parse_webhook_event(b"\xff\xfe")
    with pytest.raises(WebhookVerificationError, match="not valid JSON"):
        parse_webhook_event(b'{"x": NaN}')
    with pytest.raises(WebhookVerificationError, match="JSON object or array"):
        parse_webhook_event(b"123")
    with pytest.raises(WebhookVerificationError, match="must be a JSON object"):
        parse_webhook_batch(b"[123]")


def test_webhook_payload_timestamp_auth_caller_config_and_pii_repr() -> None:
    """Spec §S3 (EARS AC-11, AC-12): W1-W4 timestamp auth, caller errors, PII repr, and size cap."""
    secret = "whsec_s3_test"  # pragma: allowlist secret
    payload = b'{"event":"sent","MessageID":55}'
    raw_sig = _sign_hex(secret, payload)
    now_ts = int(time.time())
    ts_sig = _sign_hex(secret, f"{now_ts}.".encode("ascii") + payload)

    # W1: signed_timestamp=False ignores unauthenticated timestamp headers (stale or malformed)
    assert (
        verify_webhook_payload(
            payload,
            secret,
            headers={"X-Mailjet-Signature": raw_sig, "X-Mailjet-Timestamp": "1"},
            signed_timestamp=False,
        )
        is True
    )
    assert (
        verify_webhook_payload(
            payload,
            secret,
            headers={"X-Mailjet-Signature": raw_sig, "X-Mailjet-Timestamp": "garbage"},
            signed_timestamp=False,
        )
        is True
    )

    # W1 & W4: signed_timestamp=True with missing X-Mailjet-Timestamp returns False (no ValueError)
    assert (
        verify_webhook_payload(
            payload,
            secret,
            headers={"X-Mailjet-Signature": ts_sig},
            signed_timestamp=True,
        )
        is False
    )

    # W4: Caller configuration bugs raise ValueError/TypeError instead of returning False
    for bad_secret in ("", "   "):  # pragma: allowlist secret
        with pytest.raises(ValueError, match="webhook_secret must be a non-empty string"):
            verify_webhook_payload(payload, bad_secret, headers={"X-Mailjet-Signature": raw_sig})
    with pytest.raises(ValueError, match="max_age_seconds must be a non-negative integer"):
        verify_webhook_payload(
            payload,
            secret,
            headers={"X-Mailjet-Signature": raw_sig},
            max_age_seconds=-1,
        )
    with pytest.raises(TypeError, match="webhook_secret must be str"):
        verify_webhook_payload(payload, 123, headers={"X-Mailjet-Signature": raw_sig})  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="signed_timestamp must be bool"):
        verify_webhook_payload(
            payload,
            secret,
            headers={"X-Mailjet-Signature": raw_sig},
            signed_timestamp="yes",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match="timestamp_unix must be int or None"):
        verify_webhook_payload(
            payload,
            secret,
            headers={"X-Mailjet-Signature": raw_sig},
            timestamp_unix="100",  # type: ignore[arg-type]
        )

    # W2: WebhookEvent hides PII email and raw dict in repr, keeps hash() and email inequality
    event_a = WebhookEvent.from_dict(
        {"event": "open", "time": 1700000000, "email": "alice@example.com", "MessageID": 99},
    )
    event_b = WebhookEvent.from_dict(
        {"event": "open", "time": 1700000000, "email": "bob@example.com", "MessageID": 99},
    )
    event_a_dup = WebhookEvent.from_dict(
        {"event": "open", "time": 1700000000, "email": "alice@example.com", "MessageID": 99},
    )
    rendered = repr(event_a)
    assert "alice@example.com" not in rendered
    assert "email=" not in rendered
    assert "raw=" not in rendered
    assert type(event_a.raw) is dict
    assert event_a != event_b
    assert event_a == event_a_dup
    assert isinstance(hash(event_a), int)
    assert hash(event_a) == hash(event_a_dup)

    # W3: Size cap enforced in verify_webhook_signature and pre-copy/pre-encode in payload helpers
    oversized_bytes = b"a" * (MAX_WEBHOOK_PAYLOAD_BYTES + 1)
    assert verify_webhook_signature(oversized_bytes, "0" * 64, secret) is False
    assert verify_webhook_payload(memoryview(oversized_bytes), secret, signature=raw_sig) is False
    assert verify_webhook_payload(bytearray(oversized_bytes), secret, signature=raw_sig) is False
    assert (
        verify_webhook_payload(
            "a" * (MAX_WEBHOOK_PAYLOAD_BYTES + 1),
            secret,
            signature=raw_sig,
        )
        is False
    )
    # Multi-byte UTF-8 string whose char len <= MAX_WEBHOOK_PAYLOAD_BYTES but UTF-8 bytes > limit
    multibyte_str = "€" * ((MAX_WEBHOOK_PAYLOAD_BYTES // 3) + 2)
    assert len(multibyte_str) <= MAX_WEBHOOK_PAYLOAD_BYTES
    assert verify_webhook_payload(multibyte_str, secret, signature=raw_sig) is False
