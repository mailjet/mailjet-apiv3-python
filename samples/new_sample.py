"""Modern v1.11.0 quickstart showcasing Config, TLS context, SendPayloadBuilder, and MockMailjetClient."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from mailjet_rest import Config, MockMailjetClient
from mailjet_rest.builders import MessageBuilder, SendPayloadBuilder
from mailjet_rest.utils.guardrails import SecurityGuard


def _load_edit_contact_data() -> object:
    """Import edit_contact_data regardless of whether repo root or samples/ is on sys.path.

    Returns:
        object: The ``edit_contact_data`` callable from ``samples.contacts_sample``.
    """
    repo_root = str(Path(__file__).resolve().parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    from samples.contacts_sample import edit_contact_data  # ruff: ignore[import-outside-top-level]

    return edit_contact_data


def run_v111_quickstart() -> None:
    """Demonstrate v1.11.0 Config, redacted repr, PQC-ready TLS context, builder, and MockMailjetClient."""
    tls_ctx = SecurityGuard.create_tls_context()
    config = Config(
        version="v3.1",
        user_agent="my-app/1.0",
        dry_run=True,
        ssl_context=tls_ctx,
        max_retries=3,
    )
    print(f"Configured client settings: {config!r}")

    message = (
        MessageBuilder()
        .set_sender("pilot@mailjet.com", "Mailjet Pilot")
        .add_recipient("passenger1@mailjet.com", "Passenger 1")
        .set_subject("v1.11.0 Quickstart")
        .set_content(text="Hello from mailjet-rest v1.11.0!")
        .build()
    )
    payload = SendPayloadBuilder().add_message(message).set_sandbox_mode(True).build()

    with MockMailjetClient() as mock_client:
        mock_client.queue_response(status_code=200, payload={"Messages": [{"Status": "success"}]})
        resp = mock_client.send_v31.create(data=payload)
        print(f"Mock Send v3.1 status: {resp.status_code}")
        mock_client.assert_called_once("send_v31", "POST")


if __name__ == "__main__":
    if not os.environ.get("MJ_APIKEY_PUBLIC") or not os.environ.get("MJ_APIKEY_PRIVATE"):
        run_v111_quickstart()
        raise SystemExit(0)

    edit_contact_data = _load_edit_contact_data()
    if not callable(edit_contact_data):
        msg = "Loaded edit_contact_data is not callable."
        raise TypeError(msg)
    result = edit_contact_data()
    print(result.status_code)
    try:
        print(json.dumps(result.json(), indent=4))
    except json.decoder.JSONDecodeError:
        print(result.text)
