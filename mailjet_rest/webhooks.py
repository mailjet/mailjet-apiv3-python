"""Webhook HMAC-SHA256 verification and payload parsing helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, NoReturn, NotRequired, TypedDict

from mailjet_rest.errors import ApiError


__all__ = [
    "MAX_WEBHOOK_PAYLOAD_BYTES",
    "WebhookEvent",
    "WebhookEventPayload",
    "WebhookVerificationError",
    "parse_webhook_batch",
    "parse_webhook_event",
    "verify_webhook_payload",
    "verify_webhook_signature",
]

MAX_WEBHOOK_PAYLOAD_BYTES: Final[int] = 5 * 1024 * 1024
_DEFAULT_SIGNATURE_HEADER: Final[str] = "x-mailjet-signature"
_DEFAULT_TIMESTAMP_HEADER: Final[str] = "x-mailjet-timestamp"


class WebhookVerificationError(ApiError):
    """Raised when a Mailjet webhook payload or signature fails verification."""


class WebhookEventPayload(TypedDict):
    """Typed dictionary shape for common Mailjet webhook event fields."""

    event: str
    time: NotRequired[int]
    email: NotRequired[str]
    MessageID: NotRequired[int]
    Message_GUID: NotRequired[str]
    mj_campaign_id: NotRequired[int]
    mj_contact_id: NotRequired[int]
    CustomID: NotRequired[str]
    Payload: NotRequired[str]


@dataclass(slots=True, frozen=True)
class WebhookEvent:
    """Immutable, slotted representation of a validated Mailjet webhook event."""

    event: str
    time: int | None
    email: str | None
    message_id: int | str | None
    raw: dict[str, Any]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WebhookEvent:
        """Construct a :class:`WebhookEvent` from a validated event mapping.

        Returns:
            WebhookEvent: Typed slotted webhook event instance.
        """
        validated = _validate_event_mapping(data)
        raw_time = validated.get("time")
        raw_email = validated.get("email")
        raw_message_id = validated.get("MessageID")
        return cls(
            event=str(validated["event"]),
            time=raw_time if isinstance(raw_time, int) and not isinstance(raw_time, bool) else None,
            email=raw_email if isinstance(raw_email, str) else None,
            message_id=raw_message_id
            if isinstance(raw_message_id, (int, str)) and not isinstance(raw_message_id, bool)
            else None,
            raw=validated,
        )


def _reject_json_constant(value: str) -> NoReturn:
    msg = f"Invalid JSON constant in webhook payload: {value}"
    raise ValueError(msg)


def _loads_json_strict(raw_text: str) -> Any:
    return json.loads(raw_text, parse_constant=_reject_json_constant)


def _validate_webhook_strings(
    payload_bytes: bytes,
    signature_header: str,
    webhook_secret: str,
) -> None:
    if not isinstance(payload_bytes, bytes):
        msg = f"payload_bytes must be bytes, got {type(payload_bytes).__name__}."  # type: ignore[unreachable]
        raise TypeError(msg)
    if not isinstance(signature_header, str):
        msg = f"signature_header must be str, got {type(signature_header).__name__}."  # type: ignore[unreachable]
        raise TypeError(msg)
    if not isinstance(webhook_secret, str):
        msg = f"webhook_secret must be str, got {type(webhook_secret).__name__}."  # type: ignore[unreachable]
        raise TypeError(msg)
    if not webhook_secret or not webhook_secret.strip():
        msg = "webhook_secret must be a non-empty string."
        raise ValueError(msg)


def _validate_non_bool_int_bounds(value: object, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        msg = f"{name} must be a non-negative integer."
        raise ValueError(msg)


def _validate_webhook_replay_args(
    timestamp_unix: int | None,
    max_age_seconds: int,
    signed_timestamp: bool,
) -> None:
    if not isinstance(signed_timestamp, bool):
        msg = f"signed_timestamp must be bool, got {type(signed_timestamp).__name__}."  # type: ignore[unreachable]
        raise TypeError(msg)
    _validate_non_bool_int_bounds(max_age_seconds, "max_age_seconds")
    if timestamp_unix is not None and (isinstance(timestamp_unix, bool) or not isinstance(timestamp_unix, int)):
        msg = f"timestamp_unix must be int or None, got {type(timestamp_unix).__name__}."
        raise TypeError(msg)
    if signed_timestamp and timestamp_unix is None:
        msg = "timestamp_unix is required when signed_timestamp=True."
        raise ValueError(msg)


def _validate_webhook_inputs(
    payload_bytes: bytes,
    signature_header: str,
    webhook_secret: str,
    timestamp_unix: int | None,
    max_age_seconds: int,
    signed_timestamp: bool,
) -> None:
    _validate_webhook_strings(payload_bytes, signature_header, webhook_secret)
    _validate_webhook_replay_args(timestamp_unix, max_age_seconds, signed_timestamp)


def verify_webhook_signature(
    payload_bytes: bytes,
    signature_header: str,
    webhook_secret: str,
    *,
    timestamp_unix: int | None = None,
    max_age_seconds: int = 300,
    signed_timestamp: bool = False,
) -> bool:
    """Verify HMAC-SHA256 webhook digest via constant-time ``hmac.compare_digest``.

    Warning:
        When ``signed_timestamp=False`` (raw payload MAC), ``timestamp_unix`` is NOT covered
        by the HMAC digest. Callers MUST parse ``timestamp_unix`` from inside the authenticated
        ``payload_bytes`` JSON (e.g. Mailjet's ``"time"`` field) rather than an unauthenticated
        HTTP header, or pass ``signed_timestamp=True`` when signing ``f"{timestamp_unix}." + payload``.

    Returns:
        bool: True when the digest matches (and ``timestamp_unix`` is within ``max_age_seconds``).
    """
    _validate_webhook_inputs(
        payload_bytes,
        signature_header,
        webhook_secret,
        timestamp_unix,
        max_age_seconds,
        signed_timestamp,
    )

    if timestamp_unix is not None and abs(int(time.time()) - timestamp_unix) > max_age_seconds:
        return False

    mac_input = f"{timestamp_unix}.".encode("ascii") + payload_bytes if signed_timestamp else payload_bytes
    normalized_sig = signature_header.strip().lower().removeprefix("sha256=")
    try:
        secret_bytes = webhook_secret.encode("utf-8")
        sig_bytes = normalized_sig.encode("utf-8")
    except UnicodeEncodeError:
        return False

    expected_bytes = hmac.new(secret_bytes, mac_input, hashlib.sha256).hexdigest().encode("ascii")
    return hmac.compare_digest(expected_bytes, sig_bytes)


def _coerce_raw_payload_bytes(payload: bytes | bytearray | memoryview | str) -> bytes:
    if isinstance(payload, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(payload)
    elif isinstance(payload, str):
        try:
            raw_bytes = payload.encode("utf-8")
        except UnicodeEncodeError as exc:
            msg = "Webhook payload string contains invalid UTF-8 surrogates."
            raise WebhookVerificationError(msg) from exc
    else:
        msg = f"Webhook payload must be bytes or str, got {type(payload).__name__}."  # type: ignore[unreachable]
        raise WebhookVerificationError(msg)

    if len(raw_bytes) > MAX_WEBHOOK_PAYLOAD_BYTES:
        msg = "Webhook payload exceeds maximum allowed size."
        raise WebhookVerificationError(msg)

    return raw_bytes


def _lookup_header_ci(headers: Mapping[str, str] | None, header_name: str) -> str | None:
    if headers is None:
        return None
    target = header_name.strip().lower()
    for key, value in headers.items():
        if isinstance(key, str) and key.strip().lower() == target:
            return value if isinstance(value, str) else None
    return None


def _resolve_timestamp_from_headers(
    headers: Mapping[str, str] | None,
    timestamp_unix: int | None,
    timestamp_header_name: str,
) -> int | None:
    if timestamp_unix is not None:
        return timestamp_unix
    raw_ts = _lookup_header_ci(headers, timestamp_header_name)
    if raw_ts is None:
        return None
    stripped = raw_ts.strip()
    if not stripped:
        return None
    try:
        return int(stripped)
    except ValueError as exc:
        msg = "Webhook timestamp header is not a valid integer."
        raise WebhookVerificationError(msg) from exc


def verify_webhook_payload(
    payload: bytes | bytearray | memoryview | str,
    webhook_secret: str,
    headers: Mapping[str, str] | None = None,
    *,
    signature: str | None = None,
    signature_header_name: str = _DEFAULT_SIGNATURE_HEADER,
    timestamp_header_name: str = _DEFAULT_TIMESTAMP_HEADER,
    timestamp_unix: int | None = None,
    max_age_seconds: int = 300,
    signed_timestamp: bool = False,
) -> bool:
    """Verify a raw webhook payload (``bytes`` or ``str``) against case-insensitive headers.

    Returns:
        bool: ``True`` when the payload is within size bounds, well-formed, and passes HMAC + replay checks.
    """
    try:
        raw_bytes = _coerce_raw_payload_bytes(payload)
        sig_value = signature if signature is not None else _lookup_header_ci(headers, signature_header_name)
        if sig_value is None:
            return False
        resolved_ts = _resolve_timestamp_from_headers(headers, timestamp_unix, timestamp_header_name)
        return verify_webhook_signature(
            raw_bytes,
            sig_value,
            webhook_secret,
            timestamp_unix=resolved_ts,
            max_age_seconds=max_age_seconds,
            signed_timestamp=signed_timestamp,
        )
    except (WebhookVerificationError, TypeError, ValueError):
        return False


def _decode_json_payload(
    payload: Mapping[str, Any] | list[Any] | bytes | bytearray | memoryview | str,
) -> Mapping[str, Any] | list[Any]:
    if isinstance(payload, (Mapping, list)):
        return payload

    raw_bytes = _coerce_raw_payload_bytes(payload)
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        msg = "Webhook payload is not valid UTF-8."
        raise WebhookVerificationError(msg) from exc

    try:
        decoded = _loads_json_strict(raw_text)
    except (json.JSONDecodeError, TypeError, ValueError, RecursionError) as exc:
        msg = "Webhook payload is not valid JSON."
        raise WebhookVerificationError(msg) from exc

    if not isinstance(decoded, (Mapping, list)):
        msg = "Webhook JSON payload must decode to a JSON object or array."
        raise WebhookVerificationError(msg)

    return decoded


def _validate_event_mapping(event: object) -> dict[str, Any]:
    if not isinstance(event, Mapping):
        msg = "Webhook event must be a JSON object."
        raise WebhookVerificationError(msg)

    event_name = event.get("event")
    if not isinstance(event_name, str) or not event_name.strip():
        msg = "Webhook event is missing a valid 'event' string field."
        raise WebhookVerificationError(msg)

    if "time" in event:
        event_time = event["time"]
        if isinstance(event_time, bool) or not isinstance(event_time, int):
            msg = "Webhook event 'time' field must be an integer Unix timestamp."
            raise WebhookVerificationError(msg)

    return dict(event)


def _verify_if_secret_provided(
    payload: Mapping[str, Any] | list[Any] | bytes | bytearray | memoryview | str,
    webhook_secret: str | None,
    headers: Mapping[str, str] | None,
    *,
    signature: str | None,
    signature_header_name: str,
    timestamp_header_name: str,
    timestamp_unix: int | None,
    max_age_seconds: int,
    signed_timestamp: bool,
) -> None:
    if webhook_secret is None:
        return
    if isinstance(payload, (Mapping, list)):
        msg = "Raw payload bytes or str are required when webhook_secret is provided."
        raise WebhookVerificationError(msg)
    if not verify_webhook_payload(
        payload,
        webhook_secret,
        headers=headers,
        signature=signature,
        signature_header_name=signature_header_name,
        timestamp_header_name=timestamp_header_name,
        timestamp_unix=timestamp_unix,
        max_age_seconds=max_age_seconds,
        signed_timestamp=signed_timestamp,
    ):
        msg = "Webhook signature verification failed or timestamp expired."
        raise WebhookVerificationError(msg)


def parse_webhook_event(
    payload: Mapping[str, Any] | list[Any] | bytes | bytearray | memoryview | str,
    webhook_secret: str | None = None,
    headers: Mapping[str, str] | None = None,
    *,
    signature: str | None = None,
    signature_header_name: str = _DEFAULT_SIGNATURE_HEADER,
    timestamp_header_name: str = _DEFAULT_TIMESTAMP_HEADER,
    timestamp_unix: int | None = None,
    max_age_seconds: int = 300,
    signed_timestamp: bool = False,
) -> dict[str, Any]:
    """Verify (optional) and parse a single Mailjet webhook event dictionary.

    Accepts either a single JSON event object or a single-element JSON event array.

    Returns:
        dict[str, Any]: Validated shallow copy of the Mailjet webhook event.

    Raises:
        WebhookVerificationError: If verification fails or payload shape/size is invalid.
    """
    _verify_if_secret_provided(
        payload,
        webhook_secret,
        headers,
        signature=signature,
        signature_header_name=signature_header_name,
        timestamp_header_name=timestamp_header_name,
        timestamp_unix=timestamp_unix,
        max_age_seconds=max_age_seconds,
        signed_timestamp=signed_timestamp,
    )

    decoded = _decode_json_payload(payload)
    if isinstance(decoded, list):
        if len(decoded) != 1:
            msg = f"Expected a single webhook event, got a batch of {len(decoded)} items."
            raise WebhookVerificationError(msg)
        return _validate_event_mapping(decoded[0])

    return _validate_event_mapping(decoded)


def parse_webhook_batch(
    payload: Mapping[str, Any] | list[Any] | bytes | bytearray | memoryview | str,
    webhook_secret: str | None = None,
    headers: Mapping[str, str] | None = None,
    *,
    signature: str | None = None,
    signature_header_name: str = _DEFAULT_SIGNATURE_HEADER,
    timestamp_header_name: str = _DEFAULT_TIMESTAMP_HEADER,
    timestamp_unix: int | None = None,
    max_age_seconds: int = 300,
    signed_timestamp: bool = False,
) -> list[dict[str, Any]]:
    """Verify (optional) and parse a Mailjet single-event or batched-array webhook payload.

    Returns:
        list[dict[str, Any]]: List of validated Mailjet webhook event dictionaries.
    """
    _verify_if_secret_provided(
        payload,
        webhook_secret,
        headers,
        signature=signature,
        signature_header_name=signature_header_name,
        timestamp_header_name=timestamp_header_name,
        timestamp_unix=timestamp_unix,
        max_age_seconds=max_age_seconds,
        signed_timestamp=signed_timestamp,
    )

    decoded = _decode_json_payload(payload)
    if isinstance(decoded, Mapping):
        return [_validate_event_mapping(decoded)]

    return [_validate_event_mapping(item) for item in decoded]
