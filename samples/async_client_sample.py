"""Asynchronous Mailjet SDK usage example using AsyncClient (httpx2) and MockMailjetClient."""

from __future__ import annotations

import asyncio
import os
import uuid
from typing import TYPE_CHECKING

from mailjet_rest import Config, MockMailjetClient
from mailjet_rest.builders import MessageBuilder, SendPayloadBuilder
from mailjet_rest.utils.guardrails import SecurityGuard


if TYPE_CHECKING:
    from mailjet_rest.types import SendV31Payload


def _build_sample_payload() -> SendV31Payload:
    """Build a sandbox Send API v3.1 payload with RFC 8058 unsubscribe headers."""
    message = (
        MessageBuilder()
        .set_sender("pilot@mailjet.com", "Mailjet Pilot")
        .add_recipient("passenger1@mailjet.com", "Passenger 1")
        .set_subject("Async flight plan")
        .set_content(text="Sent asynchronously with mailjet-rest[async]!")
        .set_tracking(opens="enabled", clicks="enabled")
        .set_list_unsubscribe("https://example.com/unsubscribe", "unsubscribe@example.com")
        .build()
    )
    return SendPayloadBuilder().add_message(message).set_sandbox_mode(True).build()


async def _run_offline_mock(payload: SendV31Payload) -> None:
    """Exercise async MockMailjetClient workflows without network I/O."""
    tls_ctx = SecurityGuard.create_tls_context()
    config = Config(max_retries=2, warn_unclosed=True, user_agent="async-sample/1.0", ssl_context=tls_ctx)
    print(f"[offline mock] Config: {config!r}")

    async with MockMailjetClient() as client:
        client.queue_response(status_code=200, payload={"Messages": [{"Status": "success"}]})
        client.set_route_response(
            "contact",
            method="GET",
            payload={"Count": 1, "Total": 1, "Data": [{"ID": 101, "Email": "passenger1@mailjet.com"}]},
        )
        send_resp = await client.send_v31.create(data=payload)
        print(f"[offline mock] Send v3.1 status: {send_resp.status_code}")

        async for contact in client.contact.stream(chunk_size=100, max_items=5):
            print(f"[offline mock] Streamed contact: {contact.get('Email')}")


async def main() -> None:
    """Demonstrate AsyncClient health check, TLS context, send_v31, update, and stream pagination."""
    payload = _build_sample_payload()
    api_key = os.environ.get("MJ_APIKEY_PUBLIC", "")
    api_secret = os.environ.get("MJ_APIKEY_PRIVATE", "")
    if not api_key or not api_secret:
        await _run_offline_mock(payload)
        return

    tls_ctx = SecurityGuard.create_tls_context()
    config = Config(
        max_retries=2,
        warn_unclosed=True,
        user_agent="async-sample/1.0",
        ssl_context=tls_ctx,
    )
    try:
        from mailjet_rest import AsyncClient  # ruff: ignore[import-outside-top-level]

        async_client = AsyncClient(auth=(api_key, api_secret), config=config)
    except ImportError as exc:
        print(f"Async extra not installed ({exc}). Run: pip install 'mailjet-rest[async]'")
        return

    async with async_client as client:
        if not await client.ping():
            print("Mailjet API ping failed; check credentials or connectivity.")
            return

        print("Available endpoints:", len(client.available_endpoints))
        send_resp = await client.send_v31.create(data=payload)
        print("Send v3.1 status:", send_resp.status_code)

        first_contact_id: int | None = None
        async for contact in client.contact.stream(chunk_size=100, max_items=5):
            if first_contact_id is None and isinstance(contact.get("ID"), int):
                first_contact_id = contact["ID"]
            print("Contact:", contact.get("Email"))

        if first_contact_id is not None:
            update_resp = await client.contact.update(
                id=first_contact_id,
                data={"Name": f"Passenger {uuid.uuid4().hex[:6]}"},
            )
            print("PUT contact status:", update_resp.status_code)


if __name__ == "__main__":
    asyncio.run(main())
