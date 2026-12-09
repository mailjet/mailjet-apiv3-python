"""Modern v1.11.0 quickstart showcasing Config, TLS context, stream-rewind retries, and MockMailjetClient."""

from __future__ import annotations

import io
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from mailjet_rest import Config, MockMailjetClient
from mailjet_rest._httpx_compat import HAS_HTTPX2
from mailjet_rest._json import HAS_ORJSON
from mailjet_rest.builders import MessageBuilder, SendPayloadBuilder
from mailjet_rest.utils.guardrails import SecurityGuard
from mailjet_rest.utils.retry import TRANSIENT_STATUS_CODES, run_sync_with_retries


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


def run_stream_rewind_demo() -> None:
    """Demonstrate seekable ``io.BytesIO`` stream upload and automatic rewind on retry."""
    stream = io.BytesIO(b"email,first_name\npilot@mailjet.com,Pilot\n")
    attempts: list[bytes] = []

    with MockMailjetClient() as mock_client:
        mock_client.queue_response(status_code=503, payload={"ErrorMessage": "Transient"})
        mock_client.queue_response(status_code=200, payload={"Status": "success", "Data": [{"ID": 1}]})

        def _send_once() -> Any:
            chunk = stream.read()
            attempts.append(chunk)
            return mock_client.contactslist_csvdata.create(id=1, data=chunk.decode("utf-8"))

        response = run_sync_with_retries(
            _send_once,
            method="PUT",
            url="https://api.mailjet.com/v3/DATA/contactslist/1/CSVData/text:csv",
            raw_retries=1,
            max_retries_limit=3,
            allowed_methods=("PUT",),
            transient_status_codes=TRANSIENT_STATUS_CODES,
            max_delay=0.01,
            data=stream,
            files=None,
            retryable_errors=(OSError,),
            log=logging.getLogger("mailjet_rest.sample"),
        )
        print(f"Stream-rewind retry status: {response.status_code}, attempts={len(attempts)}")


def run_v111_quickstart() -> None:
    """Demonstrate v1.11.0 Config, optional extras status, TLS context, builder, and MockMailjetClient."""
    print(f"Optional extras: HAS_ORJSON={HAS_ORJSON} ([speedups]), HAS_HTTPX2={HAS_HTTPX2} ([async])")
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

    run_stream_rewind_demo()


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
