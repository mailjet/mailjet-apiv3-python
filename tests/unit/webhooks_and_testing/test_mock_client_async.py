"""Asynchronous unit tests for mailjet_rest.testing in-memory test doubles."""

from __future__ import annotations

import asyncio
import contextlib
import threading
import types
from typing import Any

import pytest

from mailjet_rest.errors import (
    ApiRateLimitError,
    DoesNotExistError,
    MailjetApiError,
    MailjetAuthError,
    ValidationError,
)
from mailjet_rest.testing import (
    MockEndpoint,
    MockMailjetClient,
    MockResponse,
    _MockStreamIterator,
)


def test_mock_mailjet_client_async_context_manager_and_error_status() -> None:
    """Migrated async context manager checks with awaitable MockResponse and DoesNotExistError."""

    async def _async_ctx() -> MockMailjetClient:
        async with MockMailjetClient(default_status=404) as aclient:
            resp = await aclient.contact.get(id=999)
            assert resp.status_code == 404
            with pytest.raises(DoesNotExistError):
                resp.raise_for_status()

        async with MockMailjetClient() as amc:
            create_resp = await amc.contact.create(data={"Email": "async@example.com"})
            assert create_resp.status_code == 200
            return amc

    recorded_client = asyncio.run(_async_ctx())
    assert len(recorded_client.sent_requests) == 1
    assert recorded_client.sent_requests[0]["data"] == {"Email": "async@example.com"}


def test_mock_mailjet_client_async_endpoints_crud_and_parameter_forwarding() -> None:
    """Async 1:1 parity for MockEndpoint CRUD, __call__, MappingProxyType, headers, kwargs, and slots."""

    async def _run() -> None:
        async with MockMailjetClient() as aclient:
            assert not hasattr(aclient, "__dict__")
            endpoint = aclient.send_v31
            assert isinstance(endpoint, MockEndpoint)
            assert not hasattr(endpoint, "__dict__")

            create_resp = await endpoint.create(data={"Messages": [{"Subject": "Hi"}]}, headers={"X-Test": "1"})
            assert isinstance(create_resp, MockResponse)
            assert not hasattr(create_resp, "__dict__")
            assert create_resp.status_code == 200
            assert create_resp.json()["Status"] == "success"
            create_resp.raise_for_status()

            await aclient.contact.get(id=42, filters={"Limit": 5})
            await aclient.contact.update(id=42, data={"Name": "Updated"})
            await aclient.contact.delete(id=42)
            await aclient.contact("GET", id=42, custom_flag=True)

        assert [req["method"] for req in aclient.sent_requests] == ["POST", "GET", "PUT", "DELETE", "GET"]
        assert aclient.sent_requests[0]["endpoint"] == "send_v31"
        assert aclient.sent_requests[0]["headers"] == {"X-Test": "1"}
        assert aclient.sent_requests[1]["filters"] == {"Limit": 5}
        assert aclient.sent_requests[-1]["kwargs"] == {"custom_flag": True}

        mc = MockMailjetClient(default_status=201)
        res_proxy = await mc.contact.create(
            data=types.MappingProxyType({"Email": "proxy@example.com"}),
            id=11,
            action_id="manage",
            headers={"X-H": "v"},
            timeout=5,
        )
        assert res_proxy.status_code == 201
        assert type(mc.sent_requests[-1]["data"]) is dict
        assert mc.sent_requests[-1] == {
            "endpoint": "contact",
            "method": "POST",
            "id": 11,
            "action_id": "manage",
            "data": {"Email": "proxy@example.com"},
            "filters": None,
            "headers": {"X-H": "v"},
            "kwargs": {"timeout": 5},
        }

        await mc.contact.get(id=1, filters={"Limit": 2}, action_id="a", headers={"H": "1"}, timeout=3)
        assert mc.sent_requests[-1]["method"] == "GET"
        await mc.contact.update(id=2, data={"k": "v"}, action_id="b", headers={"H": "2"}, timeout=4)
        assert mc.sent_requests[-1]["method"] == "PUT"
        await mc.contact.delete(id=4, action_id="d", timeout=6)
        assert mc.sent_requests[-1]["method"] == "DELETE"
        res_call = await mc.contact(
            method="PUT",
            id=5,
            data={"x": 1},
            filters={"f": 2},
            action_id="e",
            headers={"H": "9"},
            timeout=7,
        )
        assert res_call.status_code == 201
        assert mc.sent_requests[-1] == {
            "endpoint": "contact",
            "method": "PUT",
            "id": 5,
            "action_id": "e",
            "data": {"x": 1},
            "filters": {"f": 2},
            "headers": {"H": "9"},
            "kwargs": {"timeout": 7},
        }
        await mc.aclose()

    asyncio.run(_run())


def test_mock_response_await_json_isolation_and_error_mapping_async() -> None:
    """Verify MockResponse.__await__, json() isolation, and raise_for_status() HTTP error mapping."""

    async def _run() -> None:
        resp = MockResponse(status_code=202, _payload={"Count": 1, "Total": 1, "Data": [{"ID": 10}]}, text="ok")
        awaited = await resp
        assert awaited is resp

        first_copy = awaited.json()
        first_copy["Count"] = 999
        first_copy["Injected"] = True
        second_copy = awaited.json()
        assert second_copy["Count"] == 1
        assert "Injected" not in second_copy

        async with MockMailjetClient(default_status=200) as ok_client:
            (await ok_client.contact.get()).raise_for_status()
        async with MockMailjetClient(default_status=399) as edge_client:
            (await edge_client.contact.get()).raise_for_status()

        status_map: list[tuple[int, type[MailjetApiError]]] = [
            (400, ValidationError),
            (401, MailjetAuthError),
            (403, MailjetAuthError),
            (404, DoesNotExistError),
            (429, ApiRateLimitError),
            (500, MailjetApiError),
            (503, MailjetApiError),
        ]
        for status_code, expected_exc in status_map:
            async with MockMailjetClient(default_status=status_code) as err_client:
                err_resp = await err_client.contact.get()
                with pytest.raises(expected_exc) as exc_info:
                    err_resp.raise_for_status()
                assert exc_info.value.status_code == status_code
                assert isinstance(exc_info.value.__cause__, RuntimeError)
                assert str(exc_info.value.__cause__) == f"Mock HTTP {status_code}"

    asyncio.run(_run())


def test_mock_stream_async_iteration_and_ping_await() -> None:
    """Cover async for on MockEndpoint.stream() and _MockStreamIterator, plus await mock.ping()."""

    async def _run() -> None:
        non_empty_it = _MockStreamIterator(({"ID": 1}, {"ID": 2}))
        assert aiter(non_empty_it) is non_empty_it
        collected = [item async for item in non_empty_it]
        assert collected == [{"ID": 1}, {"ID": 2}]
        with pytest.raises(StopAsyncIteration):
            await anext(non_empty_it)

        async with MockMailjetClient(default_status=200) as aclient:
            stream_items = [
                item
                async for item in aclient.contact.stream(
                    id=7,
                    filters={"Limit": 5},
                    action_id="contactslist",
                    chunk_size=50,
                    method="GET",
                    max_items=10,
                    timeout=2,
                )
            ]
            assert stream_items == []
            assert aclient.sent_requests[-1] == {
                "endpoint": "contact",
                "method": "GET",
                "id": 7,
                "action_id": "contactslist",
                "data": None,
                "filters": {"Limit": 5},
                "kwargs": {"timeout": 2},
            }

            ping_200 = await aclient.ping(timeout=5)
            assert ping_200 is True

        ping_399 = await MockMailjetClient(default_status=399).ping()
        ping_400 = await MockMailjetClient(default_status=400).ping()
        ping_500 = await MockMailjetClient(default_status=500).ping()
        assert ping_399 is True
        assert ping_400 is False
        assert ping_500 is False

    asyncio.run(_run())


def test_mock_endpoint_async_validation_guards_and_context_exception() -> None:
    """Cover invalid ID guards, stream() errors, _hidden AttributeError, and async with exception safety."""

    async def _run() -> None:
        async with MockMailjetClient() as aclient:
            invalid_ids: tuple[Any, ...] = ("", "   ", None, True, False)
            for bad_id in invalid_ids:
                with pytest.raises(
                    ValueError, match=r"MockEndpoint\.delete\(\) requires a non-empty, non-boolean resource 'id'\."
                ):
                    await aclient.contact.delete(bad_id)

            del_zero_int_resp = await aclient.contact.delete(0)
            del_zero_resp = await aclient.contact.delete("0")
            assert del_zero_int_resp.status_code == 200
            assert del_zero_resp.status_code == 200

            with pytest.raises(ValueError, match="stream\\(\\) is designed for GET requests only"):
                aclient.contact.stream(method="POST")
            for bad_chunk in (0, -1, True, 1001):
                with pytest.raises(ValueError, match="chunk_size"):
                    aclient.contact.stream(chunk_size=bad_chunk)
            for bad_max_items in (-1, True):
                with pytest.raises(ValueError, match="max_items"):
                    aclient.contact.stream(max_items=bad_max_items)

            with pytest.raises(AttributeError, match="'MockMailjetClient' object has no attribute '_hidden'"):
                _ = aclient._hidden

        caught_async_err: RuntimeError | None = None
        err_client = MockMailjetClient()
        try:
            async with err_client:
                await err_client.contact.get(id=1)
                raise RuntimeError("async boom")
        except RuntimeError as exc:
            caught_async_err = exc
        assert caught_async_err is not None and str(caught_async_err) == "async boom"
        assert len(err_client.sent_requests) == 1

    asyncio.run(_run())


def test_mock_mailjet_client_async_response_queues_and_route_overrides() -> None:
    """Async MockMailjetClient prioritizes queued_responses FIFO, then (endpoint, method) and endpoint overrides."""
    queued_1 = MockResponse(status_code=202, _payload={"queued": "async"})
    route_post = MockResponse(status_code=201, _payload={"route": "async-post"})
    route_any = MockResponse(status_code=206, _payload={"route": "async-endpoint"})

    async def _run() -> None:
        async with MockMailjetClient(
            queued_responses=[queued_1],
            route_responses={
                ("send", "POST"): route_post,
                "contact": route_any,
            },
            default_status=200,
        ) as aclient:
            first = await aclient.contact.get()
            assert first.status_code == 202
            assert first.json() == {"queued": "async"}

            second = await aclient.send.create(data={"Messages": []})
            assert second.status_code == 201
            assert second.json() == {"route": "async-post"}

            third = await aclient.contact.get()
            assert third.status_code == 206
            assert third.json() == {"route": "async-endpoint"}

            fourth = await aclient.template.get()
            assert fourth.status_code == 200

    asyncio.run(_run())


def test_mock_response_aiter_bytes_and_aiter_lines() -> None:
    """Cover MockResponse.aiter_bytes and aiter_lines in async context."""

    async def _run() -> None:
        resp = MockResponse(status_code=200, text="alpha\nbeta")
        chunks = [chunk async for chunk in resp.aiter_bytes(chunk_size=5)]
        lines = [line async for line in resp.aiter_lines()]
        assert chunks == [b"alpha", b"\nbeta"]
        assert lines == ["alpha", "beta"]

    asyncio.run(_run())


def test_mock_stream_iterator_aiter_bytes_and_aiter_lines() -> None:
    """Cover _MockStreamIterator.aiter_bytes and aiter_lines in async context."""

    async def _run() -> None:
        mc = MockMailjetClient()
        mc.queue_response(status_code=200, payload={"Data": [{"ID": 10}]})
        stream = mc.contact.stream()
        chunks = [c async for c in stream.aiter_bytes(chunk_size=5)]
        lines = [ln async for ln in stream.aiter_lines()]
        assert b"".join(chunks) == b'{"ID":10}\n'
        assert lines == ['{"ID":10}']

    asyncio.run(_run())


def test_mock_mailjet_client_async_parity_thread_safety_and_lifecycle() -> None:
    """EARS AC-13 async parity: T1, T2, T3, T4 (aclose, max_items=0), T5, T6, T9."""

    async def _run() -> None:
        amc = MockMailjetClient()
        assert not hasattr(amc, "__dict__")
        assert amc.closed is False

        # T1: Misspelled/unknown assert* raises AttributeError
        for bad_attr in ("assert_called_with", "assret_once", "as_ert_called".replace("_ert", "ert")):
            with pytest.raises(AttributeError, match=bad_attr):
                _ = getattr(amc, bad_attr)

        # T3 & T6: Deepcopy isolation and case-insensitive slotted headers
        nested_payload: dict[str, Any] = {"Data": [{"ID": 7, "Tags": ["a"]}]}
        amc.queue_response(status_code=200, payload=nested_payload, headers={"X-Request-Id": "req-1"})
        nested_payload["Data"][0]["Tags"].append("mutated-input")
        resp = await amc.contact.get()
        assert not hasattr(resp.headers, "__dict__")
        assert resp.headers["x-request-id"] == "req-1"
        assert resp.headers["X-REQUEST-ID"] == "req-1"
        body = resp.json()
        body["Data"][0]["Tags"].append("mutated-output")
        assert resp.json()["Data"] == [{"ID": 7, "Tags": ["a"]}]

        # T4: max_items=0 records 0 requests; aclose() exhausts async stream iterator
        amc.reset()
        zero_stream = amc.contact.stream(max_items=0)
        assert [item async for item in zero_stream] == []
        assert amc.sent_requests == []

        amc.queue_response(status_code=200, payload={"Data": [{"ID": 1}, {"ID": 2}]})
        async with contextlib.aclosing(amc.contact.stream()) as astream:
            first_item = await anext(astream)
            assert first_item == {"ID": 1}
        assert [item async for item in astream] == []
        assert [ln async for ln in astream.aiter_lines()] == []
        assert [ch async for ch in astream.aiter_bytes()] == []

        # T5: Method normalization across set_route_response, __call__, and calls_for
        amc.set_route_response("send", method="post", status_code=201, payload={"sent": True})  # type: ignore[arg-type]
        post_res = await amc.send("post", data={"Messages": []})  # type: ignore[arg-type]
        assert post_res.status_code == 201
        assert len(amc.calls_for("send", "post")) == 1
        assert len(amc.calls_for("send", "POST")) == 1

        # T9: Async close / __aenter__ / __aexit__ / reset closed state tracking
        await amc.aclose()
        assert amc.closed is True
        async with amc:
            assert amc.closed is False
        assert amc.closed is True
        amc.reset()
        assert amc.closed is False

        # T2: Concurrent async tasks + background thread sharing MockMailjetClient safely
        for i in range(16):
            amc.queue_response(status_code=200, payload={"idx": i})

        def _bg_thread() -> None:
            for j in range(8):
                amc.contact.create(data={"bg": j})

        bg = threading.Thread(target=_bg_thread)
        bg.start()
        await asyncio.gather(*(amc.send_v31.create(data={"fg": k}) for k in range(8)))
        bg.join()
        assert len(amc.sent_requests) == 16
        assert amc.queued_responses == []

    asyncio.run(_run())
