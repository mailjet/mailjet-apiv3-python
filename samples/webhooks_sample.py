"""Examples for Mailjet Webhook Registration, Signature Verification, and Payload Parsing."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from typing import Any

from mailjet_rest import (
    MAX_WEBHOOK_PAYLOAD_BYTES,
    Client,
    Config,
    MockMailjetClient,
    WebhookEvent,
    WebhookVerificationError,
    parse_webhook_batch,
    parse_webhook_event,
    verify_webhook_payload,
    verify_webhook_signature,
)


def _get_client(*, dry_run: bool = False) -> Client:
    """Create a Mailjet v3 Client lazily from environment credentials."""
    return Client(
        auth=(os.environ.get("MJ_APIKEY_PUBLIC", ""), os.environ.get("MJ_APIKEY_PRIVATE", "")),
        config=Config(user_agent="webhooks-sample/1.0", dry_run=dry_run),
    )


def setup_webhook(client: Client | MockMailjetClient | None = None) -> Any:
    """POST https://api.mailjet.com/v3/REST/eventcallbackurl."""
    data = {
        "EventType": "open",
        "Url": "https://example.invalid/webhook",
        "Status": "alive",
    }
    return (client or _get_client()).eventcallbackurl.create(data=data)


def list_webhooks(client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/eventcallbackurl."""
    return (client or _get_client()).eventcallbackurl.get()


def get_webhook(webhook_id: int, client: Client | MockMailjetClient | None = None) -> Any:
    """GET https://api.mailjet.com/v3/REST/eventcallbackurl/{id}."""
    return (client or _get_client()).eventcallbackurl.get(id=webhook_id)


def update_webhook(
    webhook_id: int,
    url: str = "https://example.invalid/webhook-v2",
    client: Client | MockMailjetClient | None = None,
) -> Any:
    """PUT https://api.mailjet.com/v3/REST/eventcallbackurl/{id}."""
    return (client or _get_client()).eventcallbackurl.update(
        id=webhook_id,
        data={"Url": url, "Status": "alive"},
    )


def delete_webhook(webhook_id: int, client: Client | MockMailjetClient | None = None) -> Any:
    """DELETE https://api.mailjet.com/v3/REST/eventcallbackurl/{id}."""
    return (client or _get_client()).eventcallbackurl.delete(id=webhook_id)


def verify_webhook_demo() -> bool:
    """Demonstrate offline HMAC-SHA256 verification, WebhookEvent, and error guards.

    Returns:
        bool: ``True`` when signature, payload, single/batch parsing, and guardrails succeed.
    """
    payload = b'{"event":"open","time":1700000000,"MessageID":123456,"email":"pilot@mailjet.com"}'
    demo_secret = secrets.token_hex(16)
    sig = hmac.new(demo_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    now_ts = int(time.time())
    signed_ts_sig = hmac.new(
        demo_secret.encode("utf-8"),
        f"{now_ts}.".encode("ascii") + payload,
        hashlib.sha256,
    ).hexdigest()

    valid = verify_webhook_signature(
        payload,
        sig,
        demo_secret,
        timestamp_unix=now_ts,
        max_age_seconds=300,
    )
    expired = verify_webhook_signature(
        payload,
        sig,
        demo_secret,
        timestamp_unix=now_ts - 3600,
        max_age_seconds=300,
    )
    payload_ok = verify_webhook_payload(
        payload,
        demo_secret,
        headers={
            "X-Mailjet-Signature": f"sha256={signed_ts_sig}",
            "X-Mailjet-Timestamp": str(now_ts),
        },
        signed_timestamp=True,
    )
    single_event = parse_webhook_event(
        payload,
        demo_secret,
        headers={"X-Mailjet-Signature": sig},
    )
    typed_event = WebhookEvent.from_dict(single_event)

    batch_payload = b'[{"event":"sent","MessageID":1},{"event":"click","MessageID":2}]'
    batch_sig = hmac.new(demo_secret.encode("utf-8"), batch_payload, hashlib.sha256).hexdigest()
    batch_events = parse_webhook_batch(
        batch_payload,
        demo_secret,
        headers={"X-Mailjet-Signature": batch_sig},
    )

    invalid_rejected = False
    try:
        parse_webhook_event(payload, demo_secret, headers={"X-Mailjet-Signature": "0" * 64})
    except WebhookVerificationError:
        invalid_rejected = True

    oversized_rejected = False
    try:
        parse_webhook_event(b"x" * (MAX_WEBHOOK_PAYLOAD_BYTES + 1))
    except WebhookVerificationError:
        oversized_rejected = True

    return (
        valid
        and not expired
        and payload_ok
        and typed_event.event == "open"
        and typed_event.message_id == 123456
        and len(batch_events) == 2
        and invalid_rejected
        and oversized_rejected
    )


if __name__ == "__main__":
    demo_ok = verify_webhook_demo()
    print(f"verify_webhook_demo: {demo_ok}")
    if not os.environ.get("MJ_APIKEY_PUBLIC") or not os.environ.get("MJ_APIKEY_PRIVATE"):
        with MockMailjetClient() as mock_client:
            mock_client.set_route_response(
                "eventcallbackurl",
                method="POST",
                status_code=201,
                payload={"Count": 1, "Total": 1, "Data": [{"ID": 700}]},
            )
            created = setup_webhook(client=mock_client)
            wid = created.json()["Data"][0]["ID"]
            print(f"[offline mock] setup_webhook: {created.status_code}, id={wid}")
            print(f"[offline mock] update_webhook: {update_webhook(wid, client=mock_client).status_code}")
            print(f"[offline mock] delete_webhook: {delete_webhook(wid, client=mock_client).status_code}")
    else:
        with _get_client() as mailjet30:
            listed = list_webhooks(client=mailjet30)
            print(f"list_webhooks: {listed.status_code}")
            result = setup_webhook(client=mailjet30)
            print(f"setup_webhook: {result.status_code}")
            if result.status_code == 201 and result.json().get("Data"):
                wid = result.json()["Data"][0]["ID"]
                try:
                    print(f"get_webhook: {get_webhook(wid, client=mailjet30).status_code}")
                    print(f"update_webhook: {update_webhook(wid, client=mailjet30).status_code}")
                finally:
                    print(f"delete_webhook: {delete_webhook(wid, client=mailjet30).status_code}")
