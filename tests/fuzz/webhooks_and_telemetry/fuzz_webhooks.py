"""Atheris fuzzing target for webhook verification/parsing helpers and MockMailjetClient."""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
import warnings
from typing import Any

import atheris


warnings.simplefilter("ignore", UserWarning)

with atheris.instrument_imports(include=["mailjet_rest"]):
    from mailjet_rest.errors import ApiError
    from mailjet_rest.testing import MockMailjetClient, MockResponse
    from mailjet_rest.webhooks import (
        WebhookEvent,
        WebhookVerificationError,
        parse_webhook_batch,
        parse_webhook_event,
        verify_webhook_payload,
        verify_webhook_signature,
    )


def _fuzz_verify_webhook_payload(fdp: atheris.FuzzedDataProvider) -> None:
    raw_bytes = fdp.ConsumeBytes(96)
    body_variant = fdp.ConsumeIntInRange(0, 2)
    payload: bytes | bytearray | str
    if body_variant == 0:
        payload = raw_bytes
    elif body_variant == 1:
        payload = bytearray(raw_bytes)
    else:
        payload = fdp.ConsumeUnicodeNoSurrogates(96)

    sig_key = fdp.PickValueInList(["x-mailjet-signature", "X-Mailjet-Signature", fdp.ConsumeUnicodeNoSurrogates(24)])
    ts_key = fdp.PickValueInList(["x-mailjet-timestamp", "X-Mailjet-Timestamp", fdp.ConsumeUnicodeNoSurrogates(24)])
    chaotic_headers = {
        sig_key: fdp.ConsumeUnicodeNoSurrogates(80),
        ts_key: fdp.ConsumeUnicodeNoSurrogates(24),
    }
    try:
        res = verify_webhook_payload(
            payload,
            fdp.ConsumeUnicodeNoSurrogates(24),
            headers=chaotic_headers,
            signed_timestamp=fdp.ConsumeBool(),
            max_age_seconds=fdp.ConsumeIntInRange(-10, 600),
        )
    except ValueError:
        # Expected rejection when chaotic secret is blank or max_age_seconds < 0.
        res = False
    if not isinstance(res, bool):
        msg = "verify_webhook_payload must always return bool"
        raise AssertionError(msg)

    secret = "whsec_fuzz_roundtrip"  # pragma: allowlist secret
    now_ts = int(time.time())
    signed_ts = fdp.ConsumeBool()
    encoded_body = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    mac_input = f"{now_ts}.".encode("ascii") + encoded_body if signed_ts else encoded_body
    digest = hmac.new(secret.encode("utf-8"), mac_input, hashlib.sha256).hexdigest()
    valid_headers = {
        "X-Mailjet-Signature": f"sha256={digest}" if fdp.ConsumeBool() else digest,
        "X-Mailjet-Timestamp": str(now_ts),
    }
    if not verify_webhook_payload(
        payload,
        secret,
        headers=valid_headers,
        max_age_seconds=300,
        signed_timestamp=signed_ts,
    ):
        msg = "verify_webhook_payload rejected valid signed webhook payload"
        raise AssertionError(msg)

    if verify_webhook_payload(
        encoded_body + b"!",
        secret,
        headers=valid_headers,
        max_age_seconds=300,
        signed_timestamp=signed_ts,
    ):
        msg = "verify_webhook_payload accepted tampered webhook payload"
        raise AssertionError(msg)


def _fuzz_parse_webhooks_and_event_model(fdp: atheris.FuzzedDataProvider) -> None:
    if fdp.ConsumeBool():
        raw_candidate: Any
        choice = fdp.ConsumeIntInRange(0, 3)
        if choice == 0:
            raw_candidate = fdp.ConsumeBytes(128)
        elif choice == 1:
            raw_candidate = fdp.ConsumeUnicodeNoSurrogates(128)
        elif choice == 2:
            raw_candidate = '{"event": "sent", "score": NaN}'
        else:
            raw_candidate = {
                "event": fdp.ConsumeUnicodeNoSurrogates(16),
                "time": fdp.PickValueInList([int(time.time()), True, "bad", None]),
                "email": fdp.ConsumeUnicodeNoSurrogates(24),
                "MessageID": fdp.PickValueInList([12345, "abc", False, None]),
            }
        try:
            single = parse_webhook_event(raw_candidate)
            model = WebhookEvent.from_dict(single)
            if not model.event.strip():
                msg = "WebhookEvent.from_dict accepted blank event name"
                raise AssertionError(msg)
        except WebhookVerificationError:
            # Expected validation rejection on malformed fuzzed webhook event payloads.
            pass

        try:
            batch = parse_webhook_batch(raw_candidate)
            for item in batch:
                _ = WebhookEvent.from_dict(item)
        except WebhookVerificationError:
            # Expected validation rejection on malformed fuzzed webhook batch payloads.
            pass
        return

    now_ts = int(time.time())
    event_name = fdp.PickValueInList(["sent", "open", "click", "bounce", "spam", "blocked", "unsub"])
    msg_id: int | str = fdp.ConsumeIntInRange(1, 10_000_000) if fdp.ConsumeBool() else "guid-123"
    event_obj: dict[str, Any] = {
        "event": event_name,
        "time": now_ts,
        "email": "hook@example.com",
        "MessageID": msg_id,
    }
    secret = "whsec_parse_fuzz"  # pragma: allowlist secret
    single_bytes = json.dumps(event_obj).encode("utf-8")
    single_sig = hmac.new(secret.encode("utf-8"), single_bytes, hashlib.sha256).hexdigest()
    parsed_single = parse_webhook_event(
        single_bytes,
        secret,
        headers={"x-mailjet-signature": f"sha256={single_sig}", "x-mailjet-timestamp": str(now_ts)},
    )
    ev_model = WebhookEvent.from_dict(parsed_single)
    if ev_model.event != event_name or ev_model.time != now_ts or ev_model.message_id != msg_id:
        msg = f"WebhookEvent.from_dict field mismatch: {ev_model!r}"
        raise AssertionError(msg)

    batch_bytes = json.dumps([event_obj, {**event_obj, "event": "open"}]).encode("utf-8")
    batch_input = f"{now_ts}.".encode("ascii") + batch_bytes
    batch_sig = hmac.new(secret.encode("utf-8"), batch_input, hashlib.sha256).hexdigest()
    parsed_batch = parse_webhook_batch(
        batch_bytes,
        secret,
        headers={"X-Mailjet-Signature": batch_sig, "X-Mailjet-Timestamp": str(now_ts)},
        signed_timestamp=True,
    )
    if len(parsed_batch) != 2 or WebhookEvent.from_dict(parsed_batch[1]).event != "open":
        msg = f"parse_webhook_batch returned unexpected events: {parsed_batch!r}"
        raise AssertionError(msg)


def TestOneInput(data: bytes) -> None:
    if len(data) < 6:
        return

    fdp = atheris.FuzzedDataProvider(data)
    mode = fdp.ConsumeIntInRange(0, 4)

    try:
        if mode == 0:
            payload = fdp.ConsumeBytes(96)
            secret = fdp.ConsumeUnicodeNoSurrogates(32)
            raw_sig = fdp.ConsumeUnicodeNoSurrogates(80)
            now_ts = int(time.time())
            ts: int | None = None
            if fdp.ConsumeBool():
                ts = now_ts + fdp.ConsumeIntInRange(-600, 600)
            verify_webhook_signature(
                payload,
                raw_sig,
                secret,
                timestamp_unix=ts,
                max_age_seconds=fdp.ConsumeIntInRange(-5, 600),
            )
            return

        if mode == 1:
            payload = fdp.ConsumeBytes(96)
            raw_secret = fdp.ConsumeUnicodeNoSurrogates(24)
            if not raw_secret.strip():
                try:
                    verify_webhook_signature(payload, "0" * 64, raw_secret)
                except ValueError:
                    # Expected rejection when fuzzed webhook signing secret is empty or invalid.
                    pass
                else:
                    msg = "Empty or whitespace webhook_secret must raise ValueError"
                    raise AssertionError(msg)
            secret = raw_secret if raw_secret.strip() else "fuzz_secret"
            digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
            header = f"sha256={digest.upper()}" if fdp.ConsumeBool() else f"  {digest}  "
            now_ts = int(time.time())
            delta = fdp.ConsumeIntInRange(-500, 500)
            max_age = fdp.ConsumeIntInRange(0, 400)
            matched = verify_webhook_signature(
                payload,
                header,
                secret,
                timestamp_unix=now_ts + delta,
                max_age_seconds=max_age,
            )
            if abs(delta) > max_age + 2 and matched:
                msg = "Replay window check accepted expired webhook signature"
                raise AssertionError(msg)
            if abs(delta) + 2 <= max_age and not matched:
                msg = "Valid HMAC-SHA256 webhook signature within replay window was falsely rejected"
                raise AssertionError(msg)
            return

        if mode == 2:
            status = fdp.PickValueInList([200, 201, 204, 400, 401, 404, 429, 500, 503])
            with MockMailjetClient(default_status=status) as mock_client:
                payload_dict: dict[str, Any] = {
                    "CustomID": fdp.ConsumeUnicodeNoSurrogates(24),
                    "Subject": fdp.ConsumeUnicodeNoSurrogates(32),
                }
                mock_client.create(data=payload_dict)
                ep_name = fdp.ConsumeUnicodeNoSurrogates(24) or "send_v31"
                ep = getattr(mock_client, ep_name)
                resp = ep.create(data=payload_dict, filters={"Limit": fdp.ConsumeIntInRange(1, 100)})
                _ = resp.json()
                if isinstance(resp, MockResponse):
                    resp.raise_for_status()
            return

        if mode == 3:
            _fuzz_verify_webhook_payload(fdp)
            return

        _fuzz_parse_webhooks_and_event_model(fdp)
    except (ValueError, TypeError, AttributeError, ApiError):
        # Expected validation, type, or HTTP status error on fuzzed inputs.
        return


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
