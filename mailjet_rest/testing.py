"""In-memory test doubles for Mailjet SDK downstream unit testing."""

from __future__ import annotations

import copy
import json
import threading
from collections.abc import AsyncIterator, Generator, Iterator, Mapping, MutableMapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Self, cast

from mailjet_rest.errors import raise_mapped_http_error
from mailjet_rest.utils.routing import validate_stream_args


if TYPE_CHECKING:
    from types import TracebackType
    from typing import ClassVar

    from mailjet_rest.types import HeadersMapping, HttpMethod, PayloadType, QueryFilters, ResourceId, TimeoutType


__all__ = ["MockEndpoint", "MockMailjetClient", "MockResponse"]

_HTTP_ERROR_THRESHOLD: Final[int] = 400
_HTTP_SUCCESS_MIN: Final[int] = 200
_HTTP_SUCCESS_MAX: Final[int] = 300
_DEFAULT_MOCK_URL: Final[str] = "https://api.mailjet.com/v3/REST/mock"


def _default_mock_payload(*, status_code: int = 200) -> dict[str, Any]:
    return {
        "Status": "success" if status_code < _HTTP_ERROR_THRESHOLD else "error",
        "StatusCode": status_code,
        "Count": 0,
        "Total": 0,
        "Data": [],
    }


def _validate_chunk_size(chunk_size: int) -> None:
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
        msg = f"chunk_size must be a positive integer, got {chunk_size!r}."
        raise ValueError(msg)


class _ResolvedAwaitable:
    """Zero-overhead iterator completing ``await`` immediately with a precomputed value."""

    __slots__ = ("_value",)

    def __init__(self, value: Any) -> None:
        self._value = value

    def __await__(self) -> Generator[Any, None, Any]:
        return cast("Generator[Any, None, Any]", self)

    def __iter__(self) -> Self:
        return self

    def __next__(self) -> Any:
        raise StopIteration(self._value)


class _CaseInsensitiveHeaders(MutableMapping[str, str]):
    """Slotted stdlib case-insensitive HTTP header mapping preserving original casing."""

    __slots__ = ("_store",)
    __hash__: ClassVar[None] = None

    def __init__(self, data: Mapping[str, str] | None = None) -> None:
        self._store: dict[str, tuple[str, str]] = {}
        if data is not None:
            self.update(data)

    def __getitem__(self, key: str) -> str:
        return self._store[key.lower()][1]

    def __setitem__(self, key: str, value: str) -> None:
        self._store[key.lower()] = (key, value)

    def __delitem__(self, key: str) -> None:
        del self._store[key.lower()]

    def __iter__(self) -> Iterator[str]:
        return (orig_key for orig_key, _ in self._store.values())

    def __len__(self) -> int:
        return len(self._store)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Mapping):
            return NotImplemented
        return {k.lower(): v for k, v in self.items()} == {str(k).lower(): v for k, v in other.items()}

    def __repr__(self) -> str:
        return repr(dict(self.items()))

    def copy(self) -> _CaseInsensitiveHeaders:
        """Return a shallow copy of the case-insensitive headers mapping.

        Returns:
            _CaseInsensitiveHeaders: Cloned headers mapping.
        """
        return _CaseInsensitiveHeaders(self)


@dataclass(slots=True, eq=False)
class MockResponse:
    """In-memory response object mimicking ``requests.Response`` / ``httpx2.Response``."""

    status_code: int = 200
    _payload: dict[str, Any] = field(
        default_factory=lambda: {"Count": 0, "Total": 0, "Data": []},
    )
    text: str = ""
    headers: MutableMapping[str, str] = field(
        default_factory=lambda: _CaseInsensitiveHeaders({"Content-Type": "application/json"}),
    )
    url: str = _DEFAULT_MOCK_URL

    def __post_init__(self) -> None:
        """Normalize ``headers`` into a case-insensitive header mapping."""
        if not isinstance(self.headers, _CaseInsensitiveHeaders):
            self.headers = _CaseInsensitiveHeaders(self.headers)

    def json(self) -> dict[str, Any]:
        """Return an isolated deep copy of the synthetic JSON payload.

        Returns:
            dict[str, Any]: Synthetic Mailjet API response body.
        """
        return copy.deepcopy(self._payload)

    def raise_for_status(self) -> None:
        """Raise the matching Mailjet SDK API error when ``status_code >= 400``."""
        if self.status_code >= _HTTP_ERROR_THRESHOLD:
            raise_mapped_http_error(self, RuntimeError(f"Mock HTTP {self.status_code}"))

    @property
    def ok(self) -> bool:
        """Whether ``status_code < 400`` (``requests.Response.ok`` parity)."""
        return self.status_code < _HTTP_ERROR_THRESHOLD

    @property
    def is_success(self) -> bool:
        """Whether ``200 <= status_code < 300`` (``httpx2.Response.is_success`` parity)."""
        return _HTTP_SUCCESS_MIN <= self.status_code < _HTTP_SUCCESS_MAX

    @property
    def content(self) -> bytes:
        """Raw UTF-8 response bytes mimicking ``Response.content``."""
        if self.text:
            return self.text.encode("utf-8")
        return json.dumps(self._payload, separators=(",", ":")).encode("utf-8")

    def iter_bytes(self, chunk_size: int = 1024) -> Iterator[bytes]:
        """Yield response body bytes in fixed-size chunks.

        Yields:
            bytes: Slice of the UTF-8 response body.
        """
        _validate_chunk_size(chunk_size)
        raw = self.content
        for offset in range(0, len(raw), chunk_size):
            yield raw[offset : offset + chunk_size]

    def iter_lines(self) -> Iterator[str]:
        """Yield response body lines decoded as UTF-8.

        Yields:
            str: Individual lines from the response body.
        """
        body = self.text or self.content.decode("utf-8")
        yield from body.splitlines()

    async def aiter_bytes(self, chunk_size: int = 1024) -> AsyncIterator[bytes]:
        """Asynchronously yield response body bytes in fixed-size chunks.

        Yields:
            bytes: Slice of the UTF-8 response body.
        """
        for chunk in self.iter_bytes(chunk_size):
            yield chunk

    async def aiter_lines(self) -> AsyncIterator[str]:
        """Asynchronously yield response body lines decoded as UTF-8.

        Yields:
            str: Individual lines from the response body.
        """
        for line in self.iter_lines():
            yield line

    def __await__(self) -> Generator[Any, None, Self]:
        """Allow ``MockResponse`` instances to be ``await``ed transparently in async tests.

        Returns:
            Generator[Any, None, Self]: Awaitable iterator resolving to ``self``.
        """
        return cast("Generator[Any, None, Self]", _ResolvedAwaitable(self))


class _MockStreamIterator:
    """Dual sync/async iterator yielded by :meth:`MockEndpoint.stream`."""

    __slots__ = ("_closed", "_index", "_items", "_raw_text")

    def __init__(
        self,
        items: tuple[dict[str, Any], ...] = (),
        *,
        raw_text: str = "",
    ) -> None:
        self._items = items
        self._raw_text = raw_text
        self._index = 0
        self._closed = False

    def __iter__(self) -> Self:
        return self

    def __next__(self) -> dict[str, Any]:
        if self._closed or self._index >= len(self._items):
            raise StopIteration
        item = self._items[self._index]
        self._index += 1
        return copy.deepcopy(item)

    def __aiter__(self) -> Self:
        return self

    async def __anext__(self) -> dict[str, Any]:
        try:
            return next(self)
        except StopIteration as exc:
            raise StopAsyncIteration from exc

    def close(self) -> None:
        """Close the stream iterator and mark remaining items exhausted."""
        self._closed = True
        self._index = len(self._items)

    async def aclose(self) -> None:
        """Asynchronously close the stream iterator and mark remaining items exhausted."""
        self.close()
        await _ResolvedAwaitable(None)

    def _serialized_lines(self) -> list[str]:
        if self._closed:
            return []
        if self._raw_text:
            return self._raw_text.splitlines()
        return [json.dumps(item, separators=(",", ":")) for item in self._items]

    def iter_bytes(self, chunk_size: int = 1024) -> Iterator[bytes]:
        """Yield streamed payload bytes in fixed-size chunks.

        Args:
            chunk_size: Positive byte slice size.

        Yields:
            bytes: UTF-8 encoded chunk of the streamed payload.
        """
        _validate_chunk_size(chunk_size)
        if self._closed:
            return
        if self._raw_text:
            raw = self._raw_text.encode("utf-8")
        elif self._items:
            raw = ("\n".join(self._serialized_lines()) + "\n").encode("utf-8")
        else:
            raw = b""
        for offset in range(0, len(raw), chunk_size):
            yield raw[offset : offset + chunk_size]

    def iter_lines(self) -> Iterator[str]:
        """Yield streamed payload lines (NDJSON per item or raw text lines).

        Yields:
            str: Line from the streamed payload.
        """
        yield from self._serialized_lines()

    async def aiter_bytes(self, chunk_size: int = 1024) -> AsyncIterator[bytes]:
        """Asynchronously yield streamed payload bytes in fixed-size chunks.

        Yields:
            bytes: UTF-8 encoded chunk of the streamed payload.
        """
        for chunk in self.iter_bytes(chunk_size):
            yield chunk

    async def aiter_lines(self) -> AsyncIterator[str]:
        """Asynchronously yield streamed payload lines.

        Yields:
            str: Line from the streamed payload.
        """
        for line in self.iter_lines():
            yield line


class _MockPingResult:
    """Boolean-like ping probe result supporting both sync truth checks and ``await``."""

    __slots__ = ("_ok",)

    def __init__(self, ok: bool) -> None:
        self._ok = ok

    def __bool__(self) -> bool:
        return self._ok

    def __eq__(self, other: object) -> bool:
        if isinstance(other, (bool, _MockPingResult)):
            return self._ok is bool(other)
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self._ok)

    def __repr__(self) -> str:
        return repr(self._ok)

    def __await__(self) -> Generator[Any, None, bool]:
        return cast("Generator[Any, None, bool]", _ResolvedAwaitable(self._ok))


@dataclass(slots=True)
class MockEndpoint:
    """Recorded endpoint proxy returned by dynamic attribute access on :class:`MockMailjetClient`."""

    client: MockMailjetClient
    name: str

    def _record(
        self,
        method: HttpMethod,
        *,
        id: ResourceId | None = None,
        action_id: ResourceId | None = None,
        data: PayloadType = None,
        filters: QueryFilters | None = None,
        headers: HeadersMapping | None = None,
        **kwargs: Any,
    ) -> MockResponse:
        normalized_method = method.upper()
        recorded_data = (
            copy.deepcopy(dict(data))
            if isinstance(data, Mapping) and not isinstance(data, dict)
            else copy.deepcopy(data)
        )
        record: dict[str, Any] = {
            "endpoint": self.name,
            "method": normalized_method,
            "id": id,
            "action_id": action_id,
            "data": recorded_data,
            "filters": copy.deepcopy(dict(filters)) if filters is not None else None,
        }
        if headers is not None:
            record["headers"] = dict(headers)
        if kwargs:
            record["kwargs"] = copy.deepcopy(dict(kwargs))
        return self.client.record_request(record, normalized_method, self.name)

    def __call__(
        self,
        method: HttpMethod = "GET",
        id: ResourceId | None = None,
        data: PayloadType = None,
        filters: QueryFilters | None = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        **kwargs: Any,
    ) -> MockResponse:
        """Record an endpoint invocation and return a synthetic response.

        Returns:
            MockResponse: In-memory mock HTTP response.
        """
        return self._record(
            method,
            id=id,
            action_id=action_id,
            data=data,
            filters=filters,
            headers=headers,
            **kwargs,
        )

    def get(
        self,
        id: ResourceId | None = None,
        filters: QueryFilters | None = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        **kwargs: Any,
    ) -> MockResponse:
        """Record a mock GET request and return a synthetic response.

        Returns:
            MockResponse: In-memory mock HTTP response.
        """
        return self._record("GET", id=id, action_id=action_id, filters=filters, headers=headers, **kwargs)

    def create(
        self,
        data: PayloadType = None,
        id: ResourceId | None = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        **kwargs: Any,
    ) -> MockResponse:
        """Record a mock POST request and return a synthetic response.

        Returns:
            MockResponse: In-memory mock HTTP response.
        """
        return self._record("POST", id=id, action_id=action_id, data=data, headers=headers, **kwargs)

    def post(
        self,
        data: PayloadType = None,
        id: ResourceId | None = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        **kwargs: Any,
    ) -> MockResponse:
        """Record a mock POST request and return a synthetic response.

        Returns:
            MockResponse: In-memory mock HTTP response.
        """
        return self.create(data=data, id=id, action_id=action_id, headers=headers, **kwargs)

    def update(
        self,
        id: ResourceId | None = None,
        data: PayloadType = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        **kwargs: Any,
    ) -> MockResponse:
        """Record a mock PUT request and return a synthetic response.

        Returns:
            MockResponse: In-memory mock HTTP response.
        """
        return self._record("PUT", id=id, action_id=action_id, data=data, headers=headers, **kwargs)

    def put(
        self,
        id: ResourceId | None = None,
        data: PayloadType = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        **kwargs: Any,
    ) -> MockResponse:
        """Record a mock PUT request and return a synthetic response.

        Returns:
            MockResponse: In-memory mock HTTP response.
        """
        return self.update(id=id, data=data, action_id=action_id, headers=headers, **kwargs)

    def _validate_required_id(self, id: ResourceId, action: str) -> None:
        if id is None or isinstance(id, bool) or (isinstance(id, str) and not id.strip()):
            msg = f"{self.__class__.__name__}.{action}() requires a non-empty, non-boolean resource 'id'."
            raise ValueError(msg)

    def delete(self, id: ResourceId, action_id: ResourceId | None = None, **kwargs: Any) -> MockResponse:
        """Record a mock DELETE request and return a synthetic response.

        Returns:
            MockResponse: In-memory mock HTTP response.
        """
        self._validate_required_id(id, "delete")
        return self._record("DELETE", id=id, action_id=action_id, **kwargs)

    def stream(
        self,
        id: ResourceId | None = None,
        filters: QueryFilters | None = None,
        action_id: ResourceId | None = None,
        chunk_size: int = 1000,
        method: HttpMethod = "GET",
        *,
        max_items: int | None = None,
        **kwargs: Any,
    ) -> _MockStreamIterator:
        """Record a paginated stream request and return a sync/async iterator.

        Returns:
            _MockStreamIterator: Iterator supporting ``for``, ``async for``, and byte/line chunking.
        """
        validate_stream_args(method, chunk_size, max_items)
        if max_items == 0:
            return _MockStreamIterator()
        response = self._record(method, id=id, action_id=action_id, filters=filters, **kwargs)
        response.raise_for_status()
        payload = response.json()
        raw_items = payload.get("Data") if "Data" in payload else payload.get("items")
        if not isinstance(raw_items, list):
            raw_items = []
        items = tuple(copy.deepcopy(dict(item)) for item in raw_items if isinstance(item, Mapping))
        if max_items is not None:
            items = items[:max_items]
        return _MockStreamIterator(items, raw_text=response.text)


@dataclass(slots=True)  # ruff: ignore[too-many-public-methods]
class MockMailjetClient:
    """Drop-in in-memory Mailjet test double recording sent payloads."""

    sent_requests: list[dict[str, Any]] = field(default_factory=list)
    default_status: int = 200
    queued_responses: list[MockResponse] = field(default_factory=list)
    route_responses: dict[str | tuple[str, str], MockResponse] = field(default_factory=dict)
    closed: bool = field(default=False, init=False)
    _lock: threading.RLock = field(
        default_factory=threading.RLock,
        init=False,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        """Normalize tuple route keys to uppercase HTTP method names."""
        if self.route_responses:
            self.route_responses = {
                (key[0], key[1].upper()) if isinstance(key, tuple) else key: val
                for key, val in self.route_responses.items()
            }

    @staticmethod
    def _build_mock_response(
        response: MockResponse | None = None,
        *,
        status_code: int = 200,
        payload: dict[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        url: str = _DEFAULT_MOCK_URL,
        text: str = "",
    ) -> MockResponse:
        if response is not None:
            return response
        resolved_payload = (
            copy.deepcopy(payload) if payload is not None else _default_mock_payload(status_code=status_code)
        )
        resolved_headers = (
            _CaseInsensitiveHeaders(headers)
            if headers is not None
            else _CaseInsensitiveHeaders({"Content-Type": "application/json"})
        )
        return MockResponse(
            status_code=status_code,
            _payload=resolved_payload,
            headers=resolved_headers,
            url=url,
            text=text,
        )

    def _resolve_next_response_locked(self, endpoint: str, upper_method: str) -> MockResponse:
        if self.queued_responses:
            return self.queued_responses.pop(0)

        if (endpoint, upper_method) in self.route_responses:
            return self.route_responses[endpoint, upper_method]
        for route_key, route_resp in self.route_responses.items():
            if isinstance(route_key, tuple) and route_key[0] == endpoint and route_key[1].upper() == upper_method:
                return route_resp
        if endpoint in self.route_responses:
            return self.route_responses[endpoint]

        status = self.default_status
        return MockResponse(
            status_code=status,
            _payload=_default_mock_payload(status_code=status),
            url=f"https://api.mailjet.com/v3/REST/{endpoint}",
        )

    def record_request(
        self,
        record: dict[str, Any],
        method: str,
        endpoint: str,
    ) -> MockResponse:
        """Thread-safely record an endpoint request and resolve the next synthetic response.

        Args:
            record: Normalized recorded request dictionary.
            method: HTTP method string.
            endpoint: Target endpoint name.

        Returns:
            MockResponse: Next queued, route-matched, or default mock response.
        """
        upper_method = method.upper()
        with self._lock:
            self.sent_requests.append(record)
            return self._resolve_next_response_locked(endpoint, upper_method)

    def queue_response(
        self,
        response: MockResponse | None = None,
        *,
        status_code: int = 200,
        payload: dict[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        url: str = _DEFAULT_MOCK_URL,
        text: str = "",
    ) -> MockResponse:
        """Append a synthetic response to the FIFO :attr:`queued_responses` queue.

        Returns:
            MockResponse: The queued mock response instance.
        """
        queued = self._build_mock_response(
            response,
            status_code=status_code,
            payload=payload,
            headers=headers,
            url=url,
            text=text,
        )
        with self._lock:
            self.queued_responses.append(queued)
        return queued

    def enqueue_response(
        self,
        response: MockResponse | None = None,
        *,
        status_code: int = 200,
        payload: dict[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        url: str = _DEFAULT_MOCK_URL,
        text: str = "",
    ) -> MockResponse:
        """Alias for :meth:`queue_response`.

        Returns:
            MockResponse: The queued mock response instance.
        """
        return self.queue_response(
            response,
            status_code=status_code,
            payload=payload,
            headers=headers,
            url=url,
            text=text,
        )

    def set_route_response(
        self,
        endpoint: str,
        response: MockResponse | None = None,
        *,
        method: HttpMethod | None = None,
        status_code: int = 200,
        payload: dict[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        url: str | None = None,
        text: str = "",
    ) -> MockResponse:
        """Register a per-endpoint (and optional HTTP method) response override.

        Returns:
            MockResponse: The registered mock response instance.
        """
        target_url = url if url is not None else f"https://api.mailjet.com/v3/REST/{endpoint}"
        resolved = self._build_mock_response(
            response,
            status_code=status_code,
            payload=payload,
            headers=headers,
            url=target_url,
            text=text,
        )
        key: str | tuple[str, str] = (endpoint, method.upper()) if method is not None else endpoint
        with self._lock:
            self.route_responses[key] = resolved
        return resolved

    def calls_for(
        self,
        endpoint: str | None = None,
        method: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return recorded requests matching optional ``endpoint`` and ``method`` filters.

        Returns:
            list[dict[str, Any]]: Matching recorded request dictionaries.
        """
        normalized_method = method.upper() if method is not None else None
        with self._lock:
            snapshot = list(self.sent_requests)
        return [
            req
            for req in snapshot
            if (endpoint is None or req.get("endpoint") == endpoint)
            and (
                normalized_method is None
                or (isinstance(req.get("method"), str) and req["method"].upper() == normalized_method)
            )
        ]

    @property
    def last_request(self) -> dict[str, Any] | None:
        """Most recently recorded request, or ``None`` if no requests were made."""
        with self._lock:
            return self.sent_requests[-1] if self.sent_requests else None

    def assert_called(self, endpoint: str | None = None, method: str | None = None) -> None:
        """Assert that at least one matching request was recorded."""
        if not self.calls_for(endpoint=endpoint, method=method):
            msg = f"Expected at least one call for endpoint={endpoint!r}, method={method!r}, found 0."
            raise AssertionError(msg)

    def assert_called_once(self, endpoint: str | None = None, method: str | None = None) -> None:
        """Assert that exactly one matching request was recorded."""
        count = len(self.calls_for(endpoint=endpoint, method=method))
        if count != 1:
            msg = f"Expected exactly 1 call for endpoint={endpoint!r}, method={method!r}, found {count}."
            raise AssertionError(msg)

    def assert_not_called(self, endpoint: str | None = None, method: str | None = None) -> None:
        """Assert that zero matching requests were recorded."""
        count = len(self.calls_for(endpoint=endpoint, method=method))
        if count != 0:
            msg = f"Expected 0 calls for endpoint={endpoint!r}, method={method!r}, found {count}."
            raise AssertionError(msg)

    def assert_call_count(
        self,
        expected: int,
        endpoint: str | None = None,
        method: str | None = None,
    ) -> None:
        """Assert that exactly ``expected`` matching requests were recorded."""
        count = len(self.calls_for(endpoint=endpoint, method=method))
        if count != expected:
            msg = f"Expected {expected} calls for endpoint={endpoint!r}, method={method!r}, found {count}."
            raise AssertionError(msg)

    def reset(self) -> None:
        """Clear recorded requests, queued responses, route overrides, and closed state."""
        with self._lock:
            self.sent_requests.clear()
            self.queued_responses.clear()
            self.route_responses.clear()
            self.closed = False

    def create(self, *, data: dict[str, Any]) -> dict[str, Any]:
        """Record a payload directly and return a synthetic Mailjet status dict.

        Returns:
            dict[str, Any]: Synthetic response containing ``Status`` and ``StatusCode``.
        """
        with self._lock:
            self.sent_requests.append({"data": data})
        return {"Status": "success", "StatusCode": self.default_status}

    def __getattr__(self, name: str) -> MockEndpoint:
        """Resolve an arbitrary Mailjet endpoint proxy without network I/O.

        Returns:
            MockEndpoint: Recorded endpoint test double bound to this client.

        Raises:
            AttributeError: If ``name`` is private or a misspelled ``assert*`` attribute.
        """
        if name.startswith(("_", "assert", "assret", "as_ert".replace("_", ""))):
            msg = f"'{self.__class__.__name__}' object has no attribute '{name}'"
            raise AttributeError(msg)
        return MockEndpoint(client=self, name=name)

    def ping(self, timeout: TimeoutType = None) -> _MockPingResult:
        """Return synthetic reachability status usable synchronously or via ``await``.

        Returns:
            _MockPingResult: Truthy when ``default_status < 400``, awaitable to ``bool``.
        """
        _ = timeout
        return _MockPingResult(self.default_status < _HTTP_ERROR_THRESHOLD)

    def __repr__(self) -> str:
        """Return a concise representation of the mock client without credentials."""
        with self._lock:
            sent_count = len(self.sent_requests)
        return f"<{self.__class__.__name__} default_status={self.default_status} sent={sent_count}>"

    def close(self) -> None:
        """Close the mock client and mark :attr:`closed` ``True``."""
        with self._lock:
            self.closed = True

    async def aclose(self) -> None:
        """Asynchronously close the mock client and mark :attr:`closed` ``True``."""
        self.close()
        await _ResolvedAwaitable(None)

    def __enter__(self) -> Self:
        """Enter the synchronous context manager.

        Returns:
            Self: The active mock client instance.
        """
        with self._lock:
            self.closed = False
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        """Exit the synchronous context manager."""
        _ = (exc_type, exc_val, exc_tb)
        self.close()

    async def __aenter__(self) -> Self:
        """Enter the asynchronous context manager.

        Returns:
            Self: The active mock client instance.
        """
        with self._lock:
            self.closed = False
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        """Exit the asynchronous context manager."""
        _ = (exc_type, exc_val, exc_tb)
        await self.aclose()
