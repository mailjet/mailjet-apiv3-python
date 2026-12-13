"""Executable README & Smoke Test validating core endpoints and v1.11.0 DX features."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import os
import secrets
import time
import uuid
from collections.abc import Callable
from typing import Any

from mailjet_rest import (
    MAX_WEBHOOK_PAYLOAD_BYTES,
    ApiError,
    Client,
    Config,
    DoesNotExistError,
    MailjetAuthError,
    MockMailjetClient,
    ValidationError,
    WebhookEvent,
    WebhookVerificationError,
    parse_webhook_batch,
    parse_webhook_event,
    verify_webhook_payload,
    verify_webhook_signature,
)
from mailjet_rest.builders import MessageBuilder, SendPayloadBuilder
from mailjet_rest.utils.guardrails import SecurityGuard


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def section(title: str) -> None:
    """Print a formatted section banner."""
    print(f"\n{'=' * 60}\n[RUN] RUNNING: {title}\n{'=' * 60}")


def safe_cleanup(action: Callable[..., Any], name: str, **kwargs: Any) -> None:
    """Execute a cleanup action without failing on permission (401) or consistency (404) errors."""
    client_logger = logging.getLogger("mailjet_rest.client")
    old_level = client_logger.level
    client_logger.setLevel(logging.CRITICAL)
    try:
        res = action(**kwargs)
        if res.status_code in (200, 204):
            print(f"[OK] CLEANUP: {name} deleted successfully.")
    except MailjetAuthError:
        print(f"[WARN] CLEANUP: {name} skipped (Permission denied: Operation not allowed).")
    except DoesNotExistError:
        print(f"[WARN] CLEANUP: {name} skipped (Not found: likely eventual consistency delay).")
    except Exception as exc:
        print(f"[FAIL] CLEANUP: {name} raised unexpected exception: {exc}")
    finally:
        client_logger.setLevel(old_level)


async def _verify_mock_async_stream(mock_client: MockMailjetClient) -> list[dict[str, Any]]:
    return [item async for item in mock_client.contact.stream()]


def run_offline_v111_smoke() -> None:
    """Verify v1.11.0 Config, TLS context, MockMailjetClient, and webhook helpers offline."""
    section("Ecosystem DX (v1.11.0: Config, TLS, MockMailjetClient & Webhooks)")

    tls_ctx = SecurityGuard.create_tls_context()
    cfg = Config(dry_run=True, user_agent="smoke-runner/1.0", ssl_context=tls_ctx)
    _require("smoke-runner/1.0" in cfg.effective_user_agent, "Expected custom user_agent prefix.")
    print(f"[OK] Config & TLS context initialized: {cfg!r}")

    with MockMailjetClient() as mock_client:
        mock_client.queue_response(status_code=200, payload={"Messages": [{"Status": "success"}]})
        mock_client.set_route_response(
            "contact",
            method="GET",
            payload={"Count": 1, "Total": 1, "Data": [{"ID": 1, "Email": "pilot@mailjet.com"}]},
        )
        mock_res = mock_client.send_v31.create(data={"Messages": [{"Subject": "Offline Smoke"}]})
        _require(mock_res.status_code == 200, "MockMailjetClient queued response failed.")
        mock_client.assert_called_once("send_v31", "POST")
        _require(len(mock_client.calls_for("send_v31", "POST")) == 1, "calls_for() mismatch.")

        sync_streamed = list(mock_client.contact.stream())
        async_streamed = asyncio.run(_verify_mock_async_stream(mock_client))
        _require(len(sync_streamed) == 1 and len(async_streamed) == 1, "Sync/async stream mismatch.")
        _require(mock_client.last_request is not None, "last_request should be populated.")
        _require(len(mock_client.sent_requests) == 3, "Expected 3 sent_requests.")
        mock_client.reset()
        _require(len(mock_client.sent_requests) == 0, "reset() should clear sent_requests.")

    secret = secrets.token_hex(16)
    single_payload = b'{"event":"sent","time":1700000000,"MessageID":42,"email":"pilot@mailjet.com"}'
    single_sig = hmac.new(secret.encode("utf-8"), single_payload, hashlib.sha256).hexdigest()
    _require(
        not verify_webhook_signature(b"{}", "0" * 64, secret),
        "Expected invalid webhook signature to be rejected.",
    )
    _require(
        verify_webhook_payload(single_payload, secret, {"X-Mailjet-Signature": f"sha256={single_sig}"}),
        "verify_webhook_payload failed.",
    )
    parsed_single = parse_webhook_event(single_payload, secret, {"X-Mailjet-Signature": single_sig})
    typed_event = WebhookEvent.from_dict(parsed_single)
    _require(typed_event.event == "sent" and typed_event.message_id == 42, "WebhookEvent.from_dict failed.")

    batch_payload = b'[{"event":"open","MessageID":1},{"event":"click","MessageID":2}]'
    parsed_batch = parse_webhook_batch(batch_payload)
    _require(len(parsed_batch) == 2, "parse_webhook_batch failed.")

    try:
        parse_webhook_event(single_payload, secret, {"X-Mailjet-Signature": "0" * 64})
        raise RuntimeError("Expected WebhookVerificationError on invalid signature.")
    except WebhookVerificationError:
        # Expected: invalid HMAC signature is rejected fail-closed.
        pass

    try:
        parse_webhook_event(b"x" * (MAX_WEBHOOK_PAYLOAD_BYTES + 1))
        raise RuntimeError("Expected WebhookVerificationError on oversized payload.")
    except WebhookVerificationError:
        # Expected: oversized webhook payload (>5 MiB) is rejected.
        pass

    print("[OK] MockMailjetClient & webhook helpers passed.")


def run_readme_tests() -> None:
    """Run offline v1.11.0 smoke checks and (when credentials are set) live README checks."""
    run_offline_v111_smoke()

    api_key = os.environ.get("MJ_APIKEY_PUBLIC", "")
    api_secret = os.environ.get("MJ_APIKEY_PRIVATE", "")
    content_token = os.environ.get("MJ_CONTENT_TOKEN", "")

    if not api_key or not api_secret:
        print("[WARN] Missing Mailjet API credentials in environment variables; skipping live checks.")
        return

    with (
        Client(auth=(api_key, api_secret), version="v3.1") as mailjet_v31,
        Client(auth=(api_key, api_secret), version="v3") as mailjet_v3,
        Client(auth=content_token or (api_key, api_secret), version="v1") as mailjet_v1,
    ):
        section("Send API (v3.1) - Basic Email & Telemetry")
        message = (
            MessageBuilder()
            .set_sender("pilot@mailjet.com", "Mailjet Pilot")
            .add_recipient("passenger1@mailjet.com", "Passenger 1")
            .set_subject("README Test: Your email flight plan!")
            .set_content(text="Welcome to Mailjet!")
        ).build()
        message["CustomID"] = "Readme_Test\n[CRITICAL]_INJECTION_ATTEMPT"
        payload = SendPayloadBuilder().add_message(message).set_sandbox_mode(True).build()
        res = mailjet_v31.send.create(data=payload)
        _require(res.status_code == 200, f"Failed Send API: {res.text}")
        print("[OK] Send API passed (Check logs for sanitized CustomID).")

        section("Security Guardrails (Active Protection)")
        try:
            mailjet_v3.contact.get(headers={"X-Injected": "value\r\nBadHeader: true"})
            raise RuntimeError("SDK failed to block CRLF injection.")
        except ValueError as exc:
            print(f"[OK] Guardrail Success: Blocked Header Injection - '{exc}'")

        try:
            mailjet_v3.contact.get(verify=False)
            raise RuntimeError("SDK allowed insecure TLS connection.")
        except ValueError as exc:
            print(f"[OK] Guardrail Success: Blocked Insecure TLS - '{exc}'")

        section("Standard REST Actions (Contact Lifecycle)")
        test_email = f"readme_test_{uuid.uuid4().hex[:8]}@mailjet.com"
        res = mailjet_v3.contact.create(data={"Email": test_email})
        _require(res.status_code == 201, f"Expected 201 creating contact, got {res.status_code}")
        contact_id = res.json()["Data"][0]["ID"]
        print(f"[OK] POST (Create Contact) passed. Created ID: {contact_id}")

        res = mailjet_v3.contact.get(filters={"limit": 2, "sort": "Email desc"})
        _require(res.status_code == 200, f"Expected 200 reading contacts, got {res.status_code}")
        print("[OK] GET (Read all/Pagination) passed.")

        contact_stream = mailjet_v3.contact.stream(chunk_size=2)
        first_contact = next(contact_stream, None)
        if first_contact:
            print(f"[OK] STREAM (Basic .stream()) passed. Found Contact ID: {first_contact.get('ID')}")
        else:
            print("[WARN] STREAM (Basic .stream()) passed (Collection empty).")

        resumed_stream = mailjet_v3.contact.stream(
            filters={"Offset": 1, "sort": "ID asc"},
            chunk_size=2,
        )
        resumed_contact = next(resumed_stream, None)
        if resumed_contact:
            print(f"[OK] STREAM (Resumption via Offset) passed. Found Contact ID: {resumed_contact.get('ID')}")
        else:
            print("[WARN] STREAM (Resumption via Offset) passed (No items beyond offset 1).")

        parsed_filters = {"offset": ["0"], "limit": ["50"]}
        query_stream = mailjet_v3.contact.stream(filters=parsed_filters, chunk_size=2)
        _ = next(query_stream, None)
        print("[OK] STREAM (Query string normalization) passed.")

        res = mailjet_v3.contact.get(id=contact_id)
        _require(res.status_code == 200, f"Expected 200 reading contact, got {res.status_code}")
        print("[OK] GET (Read one) passed.")

        prop_name = f"test_prop_{uuid.uuid4().hex[:6]}"
        res_meta = mailjet_v3.contactmetadata.create(data={"Datatype": "str", "Name": prop_name, "NameSpace": "static"})
        if res_meta.status_code == 201:
            prop_id = res_meta.json()["Data"][0]["ID"]
            update_data = {"Data": [{"Name": prop_name, "Value": "John"}]}
            res = mailjet_v3.contactdata.update(id=contact_id, data=update_data)
            _require(res.status_code == 200, f"Expected 200 updating contactdata, got {res.status_code}")
            print("[OK] PUT (Update Contact Data) passed.")
            safe_cleanup(mailjet_v3.contactmetadata.delete, f"Metadata {prop_id}", id=prop_id)

        safe_cleanup(mailjet_v3.contact.delete, f"Contact {contact_id}", id=contact_id)

        section("Email API Ecosystem")
        webhook_url = f"https://www.example.com/webhook_{uuid.uuid4().hex[:6]}"
        get_webhook = mailjet_v3.eventcallbackurl.get()
        if get_webhook.status_code == 200 and get_webhook.json().get("Data"):
            w_id = get_webhook.json()["Data"][0]["ID"]
            res = mailjet_v3.eventcallbackurl.update(
                id=w_id, data={"Url": webhook_url, "Status": "alive", "EventType": "open"}
            )
        else:
            res = mailjet_v3.eventcallbackurl.create(data={"EventType": "open", "Url": webhook_url, "Status": "alive"})

        if res.status_code in (200, 201):
            w_id = res.json()["Data"][0]["ID"]
            print("[OK] Webhooks (eventcallbackurl) created/updated.")
            safe_cleanup(mailjet_v3.eventcallbackurl.delete, f"Webhook {w_id}", id=w_id)

        parse_url = f"https://www.example.com/parse_{uuid.uuid4().hex[:6]}"
        get_parse = mailjet_v3.parseroute.get()
        if get_parse.status_code == 200 and get_parse.json().get("Data"):
            p_id = get_parse.json()["Data"][0]["ID"]
            res = mailjet_v3.parseroute.update(id=p_id, data={"Url": parse_url})
        else:
            res = mailjet_v3.parseroute.create(data={"Url": parse_url})

        if res.status_code in (200, 201):
            p_id = res.json()["Data"][0]["ID"]
            print("[OK] Parse API (parseroute) created/updated.")
            safe_cleanup(mailjet_v3.parseroute.delete, f"ParseRoute {p_id}", id=p_id)

        res = mailjet_v3.contactfilter.create(
            data={
                "Description": "README Test Filter",
                "Expression": "(age<35)",
                "Name": f"README_Filter_{uuid.uuid4().hex[:6]}",
            }
        )
        if res.status_code == 201:
            f_id = res.json()["Data"][0]["ID"]
            print("[OK] Segmentation (contactfilter) created.")
            safe_cleanup(mailjet_v3.contactfilter.delete, f"ContactFilter {f_id}", id=f_id)

        res = mailjet_v3.statcounters.get(
            filters={"CounterSource": "APIKey", "CounterTiming": "Message", "CounterResolution": "Lifetime"}
        )
        _require(res.status_code == 200, f"Expected 200 from statcounters, got {res.status_code}")
        print("[OK] Statcounters passed.")

        section("Content API (v1)")
        client_logger = logging.getLogger("mailjet_rest.client")
        prev_level = client_logger.level
        client_logger.setLevel(logging.CRITICAL)
        try:
            res = mailjet_v1.data_images.create(data={"name": "test.png", "image_data": "invalid"})
            _require(res.status_code == 400, f"Expected 400 for invalid image upload, got {res.status_code}")
            print("[OK] Content API (Negative Upload) passed.")
        except (ValidationError, ApiError) as exc:
            _require(getattr(exc, "status_code", 400) == 400, f"Unexpected error status: {exc}")
            print("[OK] Content API (Negative Upload) passed.")
        finally:
            client_logger.setLevel(prev_level)

        b64_string = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
        files_payload = {
            "metadata": (None, '{"name": "readme_logo.png", "Status": "open"}', "application/json"),
            "file": ("readme_logo.png", base64.b64decode(b64_string), "image/png"),
        }
        res = mailjet_v1.data_images.create(headers={"Content-Type": None}, files=files_payload)

        if res.status_code == 201:
            image_id = res.json()["Data"][0]["ID"]
            print(f"[OK] Content API Upload passed. Image ID: {image_id}")
            time.sleep(1)
            try:
                safe_cleanup(mailjet_v1.data_images.delete, f"Image {image_id}", id=image_id)
            except (ApiError, OSError) as exc:
                print(f"Cleanup skipped for Image {image_id}: {exc}")
        else:
            print(f"[WARN] Content API Upload skipped/failed: {res.status_code}")

        section("Additional Health Checks (Read-Only & RPC-Actions)")
        health_checks = [
            ("Send", mailjet_v3.send, "ping", None),
            ("Contacts", mailjet_v3.contact, "stream", None),
            ("Webhooks", mailjet_v3.eventcallbackurl, "ping", None),
            ("Sender Validate", mailjet_v3.sender_validate, "ping", 999999),
            ("Tokens (v1)", mailjet_v1.tokens, "stream", None),
            ("Labels (v1)", mailjet_v1.labels, "stream", None),
            ("Template Contents (v1)", mailjet_v1.template_contents, "stream", 999999),
            ("Senders", mailjet_v3.sender, "stream", None),
            ("Campaigns", mailjet_v3.campaign, "stream", None),
            ("Messages", mailjet_v3.message, "stream", None),
            ("Legacy Templates", mailjet_v3.template, "stream", None),
        ]

        for name, endpoint, strategy, resource_id in health_checks:
            try:
                if strategy == "stream":
                    iterator = endpoint.stream(id=resource_id, chunk_size=1)
                    item = next(iterator, None)
                    if item is not None:
                        print(f"[OK] {name} (stream) passed (Found items).")
                    else:
                        print(f"[WARN] {name} (stream) passed (Resource exists but is empty).")
                else:
                    res = endpoint.get(id=resource_id)
                    if res.status_code in (200, 400, 405):
                        print(f"[OK] {name} (ping) passed (Status: {res.status_code}).")
                    else:
                        raise RuntimeError(f"Unexpected status {res.status_code}")

            except Exception as exc:
                status = getattr(exc, "status_code", None)
                if status is None and getattr(exc, "__cause__", None) is not None:
                    response = getattr(exc.__cause__, "response", None)
                    if response is not None:
                        status = getattr(response, "status_code", None)

                if status in (200, 400, 404, 405):
                    print(f"[OK] {name} (ping) passed (Expected status: {status}).")
                else:
                    print(f"[FAIL] {name} failed: {exc}")
                    raise RuntimeError(f"Health Check failed for {name}: {exc}") from exc

    section("AsyncClient Smoke Check (Optional [async] Extra)")
    try:
        from mailjet_rest import AsyncClient  # ruff: ignore[import-outside-top-level]

        async def _async_ping() -> None:
            async with AsyncClient(auth=(api_key, api_secret)) as aclient:
                _require("send_v31" in aclient.available_endpoints, "send_v31 missing from AsyncClient.")
                ok = await aclient.ping()
                print(f"[OK] AsyncClient.ping() -> {ok}")

        asyncio.run(_async_ping())
    except ImportError:
        print("[WARN] AsyncClient skipped (httpx2 extra not installed).")

    print(f"\n{'=' * 60}\n[DONE] ALL TESTS AND HEALTH CHECKS COMPLETED SUCCESSFULLY!\n{'=' * 60}")


if __name__ == "__main__":
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("mailjet_rest.client").setLevel(logging.DEBUG)
    logging.basicConfig(format="%(levelname)s - %(message)s")
    run_readme_tests()
