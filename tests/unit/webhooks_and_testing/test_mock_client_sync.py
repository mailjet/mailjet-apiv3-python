"""Synchronous unit tests for mailjet_rest.testing in-memory test doubles."""

from __future__ import annotations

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
    _MockPingResult,
    _MockStreamIterator,
)


def test_mock_mailjet_client_direct_create_and_slots() -> None:
    """MockMailjetClient supports direct create(data=...), custom status, and slotted layout."""
    client = MockMailjetClient()
    assert not hasattr(client, "__dict__")

    payload: dict[str, Any] = {"Messages": [{"Subject": "Direct MOD-03 test"}]}
    res = client.create(data=payload)
    assert res == {"Status": "success", "StatusCode": 200}
    assert client.sent_requests == [{"data": payload}]

    custom = MockMailjetClient(default_status=202)
    assert custom.create(data={"ping": True}) == {"Status": "success", "StatusCode": 202}


def test_mock_mailjet_client_endpoints_and_context_managers() -> None:
    """MockMailjetClient records endpoint CRUD calls, sync context managers, and HTTP errors."""
    with MockMailjetClient() as mock_client:
        endpoint = mock_client.send_v31
        assert isinstance(endpoint, MockEndpoint)
        assert not hasattr(endpoint, "__dict__")

        create_resp = endpoint.create(data={"Messages": [{"Subject": "Hi"}]}, headers={"X-Test": "1"})
        assert isinstance(create_resp, MockResponse)
        assert not hasattr(create_resp, "__dict__")
        assert create_resp.status_code == 200
        assert create_resp.json()["Status"] == "success"
        create_resp.raise_for_status()

        mock_client.contact.get(id=42, filters={"Limit": 5})
        mock_client.contact.update(id=42, data={"Name": "Updated"})
        mock_client.contact.delete(id=42)
        mock_client.contact("GET", id=42, custom_flag=True)

        with pytest.raises(AttributeError, match="no attribute '_secret'"):
            _ = mock_client._secret  # ruff: ignore[private-member-access]

    assert [req["method"] for req in mock_client.sent_requests] == ["POST", "GET", "PUT", "DELETE", "GET"]
    assert mock_client.sent_requests[0]["endpoint"] == "send_v31"
    assert mock_client.sent_requests[0]["headers"] == {"X-Test": "1"}
    assert mock_client.sent_requests[1]["filters"] == {"Limit": 5}
    assert mock_client.sent_requests[-1]["kwargs"] == {"custom_flag": True}

    with pytest.raises(ValidationError):
        MockResponse(status_code=400, text="bad payload").raise_for_status()
    with pytest.raises(MailjetApiError):
        MockResponse(status_code=503, text="unavailable").raise_for_status()


def test_testing_module_mock_client_endpoint_and_response_contracts() -> None:
    """Kill surviving mutants in mailjet_rest.testing (sync contracts)."""
    default_resp = MockResponse()
    assert default_resp.status_code == 200
    assert default_resp.text == ""
    assert default_resp.json() == {"Count": 0, "Total": 0, "Data": []}

    err_resp = MockResponse(status_code=503, text="down")
    with pytest.raises(MailjetApiError) as exc_mock:
        err_resp.raise_for_status()
    assert isinstance(exc_mock.value.__cause__, RuntimeError)
    assert str(exc_mock.value.__cause__) == "Mock HTTP 503"

    with MockMailjetClient(default_status=400) as mc_err:
        res_err = mc_err.contact.create(
            data=types.MappingProxyType({"Email": "x@y.com"}),
            id=11,
            action_id="manage",
            headers={"X-H": "v"},
            timeout=5,
        )
        assert res_err.status_code == 400
        assert res_err.json() == {
            "Status": "error",
            "StatusCode": 400,
            "Count": 0,
            "Total": 0,
            "Data": [],
        }
        rec = mc_err.sent_requests[-1]
        assert type(rec["data"]) is dict
        assert rec == {
            "endpoint": "contact",
            "method": "POST",
            "id": 11,
            "action_id": "manage",
            "data": {"Email": "x@y.com"},
            "filters": None,
            "headers": {"X-H": "v"},
            "kwargs": {"timeout": 5},
        }

        res_399 = MockMailjetClient(default_status=399).send.get(
            id=1, filters={"Limit": 2}, action_id="a", headers={"H": "1"}, timeout=3
        )
        assert res_399.json()["Status"] == "success"
        res_update = mc_err.contact.update(id=2, data={"k": "v"}, action_id="b", headers={"H": "2"}, timeout=4)
        assert res_update.status_code == 400
        res_del = mc_err.contact.delete(id=4, action_id="d", timeout=6)
        assert res_del.status_code == 400
        res_call = mc_err.contact(id=5)
        assert res_call.status_code == 400
        assert mc_err.sent_requests[-1]["method"] == "GET"


def test_mock_endpoint_parameter_forwarding() -> None:
    """Verify MockEndpoint parameter forwarding across every HTTP helper."""
    mc = MockMailjetClient(default_status=201)
    mc.contact.get(id=1, filters={"Limit": 2}, action_id="a", headers={"H": "1"}, timeout=3)
    assert mc.sent_requests[-1] == {
        "endpoint": "contact",
        "method": "GET",
        "id": 1,
        "action_id": "a",
        "data": None,
        "filters": {"Limit": 2},
        "headers": {"H": "1"},
        "kwargs": {"timeout": 3},
    }
    mc.contact.update(id=2, data={"k": "v"}, action_id="b", headers={"H": "2"}, timeout=4)
    assert mc.sent_requests[-1] == {
        "endpoint": "contact",
        "method": "PUT",
        "id": 2,
        "action_id": "b",
        "data": {"k": "v"},
        "filters": None,
        "headers": {"H": "2"},
        "kwargs": {"timeout": 4},
    }
    mc.contact.delete(id=4, action_id="d", timeout=6)
    assert mc.sent_requests[-1] == {
        "endpoint": "contact",
        "method": "DELETE",
        "id": 4,
        "action_id": "d",
        "data": None,
        "filters": None,
        "kwargs": {"timeout": 6},
    }
    mc.contact(method="PUT", id=5, data={"x": 1}, filters={"f": 2}, action_id="e", headers={"H": "9"}, timeout=7)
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


def test_mock_response_json_isolation_and_error_mapping() -> None:
    """MockResponse.json() returns an isolated shallow copy and raise_for_status() maps HTTP codes."""
    resp = MockResponse(status_code=200, _payload={"Count": 1, "Total": 1, "Data": [{"ID": 10}]})
    first_copy = resp.json()
    first_copy["Count"] = 999
    first_copy["Injected"] = True
    second_copy = resp.json()
    assert second_copy["Count"] == 1
    assert "Injected" not in second_copy

    MockResponse(status_code=200).raise_for_status()
    MockResponse(status_code=399).raise_for_status()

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
        err_resp = MockResponse(status_code=status_code, text=f"http-{status_code}")
        with pytest.raises(expected_exc) as exc_info:
            err_resp.raise_for_status()
        assert exc_info.value.status_code == status_code
        assert isinstance(exc_info.value.__cause__, RuntimeError)
        assert str(exc_info.value.__cause__) == f"Mock HTTP {status_code}"


def test_mock_stream_iterator_and_ping_result_contracts() -> None:
    """Cover _MockStreamIterator sync iteration, MockEndpoint.stream(), and _MockPingResult semantics."""
    non_empty_it = _MockStreamIterator(({"ID": 1}, {"ID": 2}))
    assert iter(non_empty_it) is non_empty_it
    assert list(non_empty_it) == [{"ID": 1}, {"ID": 2}]
    with pytest.raises(StopIteration):
        next(non_empty_it)

    empty_it = _MockStreamIterator()
    assert list(empty_it) == []

    mc = MockMailjetClient(default_status=200)
    streamed = mc.contact.stream(
        id=7,
        filters={"Limit": 5},
        action_id="contactslist",
        chunk_size=50,
        method="GET",
        max_items=10,
        timeout=2,
    )
    assert isinstance(streamed, _MockStreamIterator)
    assert list(streamed) == []
    assert mc.sent_requests[-1] == {
        "endpoint": "contact",
        "method": "GET",
        "id": 7,
        "action_id": "contactslist",
        "data": None,
        "filters": {"Limit": 5},
        "kwargs": {"timeout": 2},
    }

    ping_ok = mc.ping(timeout=5)
    ping_edge = MockMailjetClient(default_status=399).ping()
    ping_err = MockMailjetClient(default_status=400).ping()
    ping_500 = MockMailjetClient(default_status=500).ping()

    assert isinstance(ping_ok, _MockPingResult)
    assert bool(ping_ok) is True
    assert bool(ping_edge) is True
    assert bool(ping_err) is False
    assert bool(ping_500) is False

    assert ping_ok == True  # noqa: E712
    assert ping_ok != False  # noqa: E712
    assert ping_err == False  # noqa: E712
    assert ping_err != True  # noqa: E712
    assert ping_ok == _MockPingResult(True)
    assert ping_ok != _MockPingResult(False)
    assert ping_ok.__eq__("yes") is NotImplemented
    assert ping_ok != "yes"
    assert ping_ok != 1
    assert hash(ping_ok) == hash(True)
    assert hash(ping_err) == hash(False)
    assert repr(ping_ok) == "True"
    assert repr(ping_err) == "False"


def test_mock_endpoint_validation_guards_and_close_semantics() -> None:
    """Cover invalid ID guards on delete, stream() arg errors, _hidden AttributeError, and close()."""
    mc = MockMailjetClient()
    invalid_ids: tuple[Any, ...] = ("", "   ", None, True, False)
    for bad_id in invalid_ids:
        with pytest.raises(
            ValueError, match=r"MockEndpoint\.delete\(\) requires a non-empty, non-boolean resource 'id'\."
        ):
            mc.contact.delete(bad_id)

    # Numeric zero and string "0" remain valid identifiers
    del_zero_int_resp = mc.contact.delete(0)
    del_zero_resp = mc.contact.delete("0")
    assert del_zero_int_resp.status_code == 200
    assert del_zero_resp.status_code == 200

    with pytest.raises(ValueError, match="stream\\(\\) is designed for GET requests only"):
        mc.contact.stream(method="POST")
    for bad_chunk in (0, -1, True, 1001):
        with pytest.raises(ValueError, match="chunk_size"):
            mc.contact.stream(chunk_size=bad_chunk)
    for bad_max_items in (-1, True):
        with pytest.raises(ValueError, match="max_items"):
            mc.contact.stream(max_items=bad_max_items)

    with pytest.raises(AttributeError, match="'MockMailjetClient' object has no attribute '_hidden'"):
        _ = mc._hidden

    mc.close()

    caught_sync_err: RuntimeError | None = None
    err_mc = MockMailjetClient()
    try:
        with err_mc:
            err_mc.contact.get(id=1)
            raise RuntimeError("boom")
    except RuntimeError as exc:
        caught_sync_err = exc
    assert caught_sync_err is not None and str(caught_sync_err) == "boom"
    assert len(err_mc.sent_requests) == 1


def test_mock_mailjet_client_response_queues_and_route_overrides() -> None:
    """MockMailjetClient prioritizes queued_responses FIFO, then (endpoint, method) and endpoint route overrides."""
    queued_1 = MockResponse(status_code=202, _payload={"queued": 1})
    route_post = MockResponse(status_code=201, _payload={"route": "post-override"})
    route_any = MockResponse(status_code=206, _payload={"route": "endpoint-override"})

    with MockMailjetClient(
        queued_responses=[queued_1],
        route_responses={
            ("send", "POST"): route_post,
            "contact": route_any,
        },
        default_status=200,
    ) as client:
        first = client.contact.get()
        assert first.status_code == 202
        assert first.json() == {"queued": 1}

        second = client.send.create(data={"Messages": []})
        assert second.status_code == 201
        assert second.json() == {"route": "post-override"}

        third = client.contact.get()
        assert third.status_code == 206
        assert third.json() == {"route": "endpoint-override"}

        fourth = client.template.get()
        assert fourth.status_code == 200


def test_mock_mailjet_client_assertions_helpers_and_response_streaming() -> None:
    """Cover MockMailjetClient assertion helpers, reset, repr, and MockResponse streaming/status props."""
    mc = MockMailjetClient(default_status=201)
    assert mc.last_request is None
    assert "MockMailjetClient" in repr(mc)

    mc.enqueue_response(status_code=200, payload={"ok": True}, text="line1\nline2")
    mc.set_route_response("contact", method="POST", status_code=202, payload={"created": True})

    r1 = mc.template.get()
    assert r1.ok is True
    assert r1.is_success is True
    assert r1.content == b"line1\nline2"
    assert list(r1.iter_bytes(chunk_size=5)) == [b"line1", b"\nline", b"2"]
    assert list(r1.iter_lines()) == ["line1", "line2"]

    r2 = mc.contact.create(data={"Email": "a@example.com"})
    assert r2.status_code == 202
    assert mc.last_request is not None
    assert mc.last_request["endpoint"] == "contact"

    mc.assert_called("contact", "POST")
    mc.assert_called_once("template", "GET")
    mc.assert_not_called("send", "POST")
    mc.assert_call_count(2)

    with pytest.raises(AssertionError):
        mc.assert_called("send")
    with pytest.raises(AssertionError):
        mc.assert_called_once("send")
    with pytest.raises(AssertionError):
        mc.assert_not_called("contact")
    with pytest.raises(AssertionError):
        mc.assert_call_count(99)

    mc.reset()
    assert mc.sent_requests == []
    assert mc.last_request is None


def test_mock_mailjet_client_queue_kwargs_and_ping_status() -> None:
    """Cover MockMailjetClient.queue_response, post/put/delete aliases, and ping false on 500."""
    mc = MockMailjetClient(default_status=500)
    assert bool(mc.ping()) is False

    queued = mc.queue_response(status_code=200, payload={"ok": 1}, headers={"X-Test": "1"})
    assert queued.headers["X-Test"] == "1"
    post_resp = mc.send.post(data={"Messages": []})
    assert post_resp.status_code == 200
    put_resp = mc.contact.put(id=1, data={"Name": "x"})
    assert put_resp.status_code == 500
    del_resp = mc.contact.delete(id=1)
    assert del_resp.status_code == 500


def test_mock_stream_iterator_iter_bytes_and_iter_lines() -> None:
    """Cover _MockStreamIterator.iter_bytes and iter_lines for items, raw_text, and empty payloads."""
    mc = MockMailjetClient()
    mc.queue_response(status_code=200, payload={"Data": [{"ID": 1}, {"ID": 2}]})
    stream_items = mc.contact.stream()
    assert list(stream_items.iter_lines()) == ['{"ID":1}', '{"ID":2}']
    assert b"".join(stream_items.iter_bytes(chunk_size=4)) == b'{"ID":1}\n{"ID":2}\n'

    mc.queue_response(status_code=200, text="raw1\nraw2")
    stream_raw = mc.contact.stream()
    assert list(stream_raw.iter_lines()) == ["raw1", "raw2"]
    assert b"".join(stream_raw.iter_bytes(chunk_size=4)) == b"raw1\nraw2"

    mc.queue_response(status_code=200, payload={"Data": []})
    stream_empty = mc.contact.stream()
    assert list(stream_empty.iter_bytes()) == []


def test_mock_mailjet_client_sync_parity_thread_safety_and_lifecycle() -> None:
    """EARS AC-13 (T1-T6, T9): typo guards, RLock, deepcopy, stream close/max_items=0, CI headers, closed."""
    mc = MockMailjetClient(
        route_responses={("send", "post"): MockResponse(status_code=201, _payload={"ok": 1})},
    )
    assert not hasattr(mc, "__dict__")
    assert mc.closed is False

    # T1: Misspelled or unknown assert* attributes raise AttributeError
    for bad_attr in ("assert_called_with", "assertfoo", "assret_called", "as_ert_not_called".replace("_ert", "ert")):
        with pytest.raises(AttributeError, match=bad_attr):
            _ = getattr(mc, bad_attr)

    # T3: Deepcopy isolation on queued/route payloads and MockResponse.json()
    source_payload: dict[str, Any] = {"Data": [{"ID": 1, "Meta": {"tier": "pro"}}]}
    mc.queue_response(status_code=200, payload=source_payload, headers={"X-Rate-Limit": "99"})
    source_payload["Data"][0]["ID"] = 999
    resp = mc.contact.get()
    first_json = resp.json()
    assert first_json["Data"][0]["ID"] == 1
    first_json["Data"][0]["Meta"]["tier"] = "mutated"
    first_json["Data"].append({"ID": 2})
    assert resp.json()["Data"] == [{"ID": 1, "Meta": {"tier": "pro"}}]

    # T6: Case-insensitive MockResponse.headers without dict __dict__
    assert not hasattr(resp.headers, "__dict__")
    assert resp.headers["x-rate-limit"] == "99"
    assert resp.headers["X-RATE-LIMIT"] == "99"
    assert resp.headers.get("x-rate-limit") == "99"
    assert "x-rate-limit" in resp.headers
    resp.headers["x-rate-limit"] = "88"
    assert resp.headers["X-Rate-Limit"] == "88"
    del resp.headers["X-RATE-LIMIT"]
    assert "x-rate-limit" not in resp.headers

    direct_resp = MockResponse(headers={"Content-Type": "text/plain"})
    assert not hasattr(direct_resp.headers, "__dict__")
    assert direct_resp.headers["content-type"] == "text/plain"
    assert direct_resp.headers == {"CONTENT-TYPE": "text/plain"}

    # T4: stream(max_items=0) short-circuits with 0 recorded requests, and close() exhausts stream
    mc.reset()
    empty_stream = mc.contact.stream(max_items=0)
    assert list(empty_stream) == []
    assert mc.sent_requests == []

    mc.queue_response(status_code=200, payload={"Data": [{"ID": 10}, {"ID": 20}]})
    with contextlib.closing(mc.contact.stream()) as active_stream:
        assert next(active_stream) == {"ID": 10}
    assert list(active_stream) == []
    assert list(active_stream.iter_lines()) == []
    assert list(active_stream.iter_bytes()) == []

    # T5: Case-insensitive HTTP method normalization on routes, recording, and calls_for
    mc.set_route_response("template", method="put", status_code=202, payload={"updated": True})  # type: ignore[arg-type]
    put_resp = mc.template("put", id=5, data={"Name": "N"})  # type: ignore[arg-type]
    assert put_resp.status_code == 202
    assert mc.last_request is not None and mc.last_request["method"] == "PUT"
    assert len(mc.calls_for("template", "put")) == 1
    assert len(mc.calls_for("template", "PUT")) == 1

    # T9: closed lifecycle tracking across close(), __enter__, __exit__, and reset()
    mc.close()
    assert mc.closed is True
    with mc:
        assert mc.closed is False
    assert mc.closed is True
    mc.reset()
    assert mc.closed is False

    # T2: Thread-safe concurrent request recording & FIFO queue popping
    total_calls = 40
    for idx in range(total_calls):
        mc.queue_response(status_code=200, payload={"seq": idx})
    barrier = threading.Barrier(8)
    seen_seqs: list[int] = []
    seen_lock = threading.Lock()

    def _worker(worker_id: int) -> None:
        barrier.wait()
        for step in range(5):
            r = mc.send_v31.create(data={"worker": worker_id, "step": step})
            with seen_lock:
                seen_seqs.append(r.json()["seq"])

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(mc.sent_requests) == total_calls
    assert sorted(seen_seqs) == list(range(total_calls))
    assert mc.queued_responses == []
