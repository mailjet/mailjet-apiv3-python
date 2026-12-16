#!/usr/bin/env python3
"""Fuzz test for Network Resilience and 'Evil Server' payload handling.
Adapts Mailgun's robust requests.Session.send interception to test
how Mailjet handles chaotic upstream API JSON and connection drops.
"""

import gc
import json
import logging
import sys
from typing import Any

import atheris
import requests


with atheris.instrument_imports(include=["mailjet_rest"]):
    from mailjet_rest import Client
    from mailjet_rest.errors import ApiError

# Globally disable all SDK logging during fuzzing to maximize executions/sec
logging.disable(logging.CRITICAL)

_client = Client(auth=("test", "test"), version="v3", max_retries=0)
_original_send = _client.session.send
_exec_count = 0

_TRANSPORT_PANICS: tuple[tuple[type[requests.exceptions.RequestException], str], ...] = (
    (requests.exceptions.ConnectionError, "Fuzzed Connection Drop"),
    (requests.exceptions.Timeout, "Fuzzed Timeout"),
    (requests.exceptions.TooManyRedirects, "Infinite Redirect Loop"),
    (requests.exceptions.ChunkedEncodingError, "Fuzzed Chunk Error"),
)


def TestOneInput(data: bytes) -> None:
    global _exec_count
    if len(data) < 20:
        return

    _exec_count += 1
    if _exec_count % 2000 == 0:
        gc.collect()

    fdp = atheris.FuzzedDataProvider(data)

    def evil_send(request: Any, **kwargs: Any) -> requests.Response:
        if fdp.ConsumeBool():
            # 1. Simulate violent network transport panics
            exc_cls, exc_msg = fdp.PickValueInList(_TRANSPORT_PANICS)
            raise exc_cls(exc_msg)

        # 2. Simulate malformed upstream API JSON and semantic error payloads
        resp = requests.Response()
        resp.status_code = fdp.PickValueInList([200, 400, 401, 403, 429, 500, 502, 503])

        # Fuzz the body (could be HTML, half-written JSON, or binary garbage)
        resp._content = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 1024))

        # Inject malformed or bizarre Content-Type headers
        resp.headers = requests.structures.CaseInsensitiveDict(
            {
                fdp.ConsumeUnicodeNoSurrogates(16): fdp.ConsumeUnicodeNoSurrogates(32),
                "Content-Type": fdp.PickValueInList(["application/json", "text/html", "unknown/unknown"]),
            }
        )

        resp.request = request
        return resp

    _client.session.send = evil_send  # type: ignore[method-assign]

    try:
        # Trigger the malicious payload response
        _client.send.create(data={"dummy": "data"})

    except (ApiError, requests.exceptions.RequestException, json.JSONDecodeError, ValueError, TypeError):
        # SUCCESS: The SDK gracefully caught the garbage and wrapped/rejected it.
        pass
    except Exception as e:
        # UNHANDLED CRASH: If we leak a native RecursionError, KeyError, or MemoryError
        raise RuntimeError(f"CRITICAL: SDK crashed handling Evil Server response: {type(e).__name__} - {e}") from e
    finally:
        # Restore the mock to avoid state bleed
        _client.session.send = _original_send  # type: ignore[method-assign]


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
