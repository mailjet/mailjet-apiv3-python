#!/usr/bin/env python3
"""Executes rapid-fire sequences of Mailjet Client operations to isolate
CPU/Memory leaks and instance-level state corruption.
"""

import gc
import logging
import sys
import typing
from collections.abc import Callable

import atheris


with atheris.instrument_imports(include=["mailjet_rest"]):
    from mailjet_rest import Client
    from mailjet_rest.errors import ApiError, ValidationError

logging.disable(logging.CRITICAL)


class _StubSequenceResponse:
    """Zero-retention stub response for rapid sequence fuzzing."""

    __slots__ = ()
    status_code = 200
    text = "{}"

    @staticmethod
    def json() -> dict[str, typing.Any]:
        return {}

    @staticmethod
    def raise_for_status() -> None:
        return None


_client = Client(auth=("test", "test"), version="v3", max_retries=0)
# Mock network to isolate the CPU on internal SDK memory mutations
_client.session.request = lambda *_args, **_kwargs: _StubSequenceResponse()  # type: ignore[method-assign,assignment]
_exec_count = 0


def TestOneInput(data: bytes) -> None:
    global _exec_count
    if len(data) < 10:
        return

    _exec_count += 1
    if _exec_count % 2000 == 0:
        _client._endpoint_cache.clear()
        gc.collect()

    fdp = atheris.FuzzedDataProvider(data)

    # A pool of operational mutations
    actions: list[Callable[[], typing.Any]] = [
        lambda: _client.contact.create(data={"Email": fdp.ConsumeUnicodeNoSurrogates(15)}),
        lambda: _client.contact.get(id=fdp.ConsumeInt(10000)),
        lambda: _client.send.create(data={"Messages": []}),
        lambda: setattr(_client.config, "timeout", fdp.ConsumeFloat()),
        lambda: _client.template.update(id=fdp.ConsumeInt(100), data={"Name": fdp.ConsumeUnicodeNoSurrogates(10)}),
    ]

    # Execute between 1 and 50 rapid-fire operations on the identical client memory object
    num_steps = fdp.ConsumeIntInRange(1, 50)

    try:
        for _ in range(num_steps):
            action = fdp.PickValueInList(actions)
            action()

    except (ApiError, ValueError, TypeError, AttributeError, ValidationError, KeyError):
        # Expected validation exceptions traversing state sequence.
        pass
    except Exception as e:
        raise RuntimeError(f"SEQUENCE CRASH: Unhandled memory/state fault: {e}") from e
    finally:
        _client.config.timeout = 60.0


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
