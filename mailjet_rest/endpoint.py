"""API Endpoint routing and request building."""

from __future__ import annotations

import sys
import threading
from typing import TYPE_CHECKING, Any, ClassVar

from mailjet_rest.utils.routing import (
    build_endpoint_headers,
    build_endpoint_url,
    cast_query_param,
    emit_deprecation_if_needed,
    normalize_stream_filters,
    parse_stream_page,
    prepare_call_payload_and_headers,
    resolve_dynamic_route,
    resolve_registry_route,
    split_endpoint_parts,
    validate_stream_args,
)


if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Generator
    from typing import Protocol

    import httpx2
    import requests

    from mailjet_rest.types import (
        HeadersMapping,
        HttpMethod,
        PayloadType,
        QueryFilters,
        RequestHeaders,
        ResourceId,
        TimeoutType,
    )

    class _SyncClientProtocol(Protocol):
        config: Any

        def api_call(
            self,
            method: HttpMethod,
            url: str,
            filters: QueryFilters | None = None,
            data: PayloadType = None,
            headers: HeadersMapping | None = None,
            timeout: TimeoutType = None,
            **kwargs: Any,
        ) -> requests.Response:
            raise NotImplementedError

    class _AsyncClientProtocol(Protocol):
        config: Any

        async def api_call(
            self,
            method: HttpMethod,
            url: str,
            filters: QueryFilters | None = None,
            data: PayloadType = None,
            headers: HeadersMapping | None = None,
            timeout: TimeoutType = None,
            **kwargs: Any,
        ) -> httpx2.Response:
            raise NotImplementedError


__all__ = ["AsyncEndpoint", "BaseEndpoint", "Endpoint"]


def _init_stream_state(
    endpoint: BaseEndpoint,
    method: HttpMethod,
    filters: QueryFilters | None,
    chunk_size: int,
    max_items: int | None,
) -> tuple[dict[str, Any], int | None]:
    """Validate stream arguments and return normalized filters and initial offset.

    Returns:
        tuple[dict[str, Any], int | None]: Normalized filters and initial offset (or ``None`` when ``max_items == 0``).
    """
    endpoint._validate_stream_args(method, chunk_size, max_items)  # ruff: ignore[private-member-access]
    current_filters, current_offset = endpoint._normalize_stream_filters(filters, chunk_size)  # ruff: ignore[private-member-access]
    return current_filters, None if max_items == 0 else current_offset


def _consume_stream_page(
    endpoint: BaseEndpoint,
    response: Any,
    page_limit: int,
    current_offset: int,
    max_items: int | None,
    yielded: int,
) -> tuple[list[dict[str, Any]], int, int | None]:
    """Extract, slice, and compute next pagination offset for a single stream page.

    Returns:
        tuple[list[dict[str, Any]], int, int | None]: Items to yield, updated yielded count, and next offset.
    """
    data = endpoint._extract_stream_page(response)  # ruff: ignore[private-member-access]
    page_slice = data if max_items is None else data[: max(0, max_items - yielded)]
    new_yielded = yielded + len(page_slice)
    if max_items is not None and new_yielded >= max_items:
        return page_slice, new_yielded, None
    return page_slice, new_yielded, endpoint._next_stream_offset(data, page_limit, current_offset)  # ruff: ignore[private-member-access]


class BaseEndpoint:
    """Shared URL routing, header composition, and pagination base for sync and async endpoints."""

    __slots__ = ("_action_parts", "_name_lower", "_resource_lower", "client", "name")

    # Mailjet API pagination ceiling (https://dev.mailjet.com/docs/api-reference#pagination--sorting)
    MAX_LIMIT: ClassVar[int] = 1000
    client: Any
    name: str
    _name_lower: str
    _resource_lower: str
    _action_parts: list[str]

    def __init__(self, client: Any, name: str) -> None:
        """Initialize the endpoint handler with the parent client and route name."""
        self.client: Any = client
        self.name = name
        self._name_lower, self._resource_lower, self._action_parts = split_endpoint_parts(name)

    def __repr__(self) -> str:
        """Return a readable representation of this endpoint wrapper.

        Returns:
            str: Formatted endpoint representation.
        """
        return f"<{self.__class__.__name__} name={self.name!r}>"

    def _resolve_registry_route(
        self, base_url: str, version: str, id_val: ResourceId | None, action_id: ResourceId | None
    ) -> tuple[str, ResourceId | None, ResourceId | None]:
        return resolve_registry_route(self.name, base_url, version, id_val, action_id)

    def _resolve_dynamic_route(
        self, base_url: str, version: str, id_val: ResourceId | None, action_id: ResourceId | None
    ) -> tuple[str, ResourceId | None, ResourceId | None]:
        return resolve_dynamic_route(
            self._name_lower,
            self._resource_lower,
            self._action_parts,
            base_url,
            version,
            id_val,
            action_id,
        )

    def _check_deprecation(self) -> None:
        emit_deprecation_if_needed(self._name_lower, self._resource_lower)

    def _build_url(self, id_val: ResourceId | None = None, action_id: ResourceId | None = None) -> str:
        self._check_deprecation()
        return build_endpoint_url(
            self.name,
            self._name_lower,
            self._resource_lower,
            self._action_parts,
            self.client.config.api_url,
            self.client.config.version,
            id_val=id_val,
            action_id=action_id,
            check_deprecation=False,
        )

    def _build_headers(self, custom_headers: HeadersMapping | None = None) -> RequestHeaders:
        return build_endpoint_headers(self._name_lower, custom_headers)

    @staticmethod
    def _cast_query_param(orig_ref: Any, raw_values: Any) -> Any:
        return cast_query_param(orig_ref, raw_values)

    @classmethod
    def _normalize_stream_filters(cls, filters: QueryFilters | None, chunk_size: int) -> tuple[dict[str, Any], int]:
        return normalize_stream_filters(filters, chunk_size)

    @classmethod
    def _validate_stream_args(cls, method: HttpMethod, chunk_size: int, max_items: int | None) -> None:
        validate_stream_args(method, chunk_size, max_items, max_limit=cls.MAX_LIMIT)

    @staticmethod
    def _parse_stream_page(response: Any) -> list[dict[str, Any]]:
        return parse_stream_page(response)

    def _extract_stream_page(self, response: Any) -> list[dict[str, Any]]:
        if hasattr(response, "raise_for_status"):
            response.raise_for_status()
        return self._parse_stream_page(response)

    @staticmethod
    def _prepare_stream_page(
        current_filters: dict[str, Any],
        current_offset: int,
        chunk_size: int,
        max_items: int | None,
        yielded: int,
    ) -> tuple[dict[str, Any], int]:
        page_limit = min(chunk_size, max_items - yielded) if max_items is not None else chunk_size
        current_filters["Limit"] = page_limit
        current_filters["Offset"] = current_offset
        return current_filters.copy(), page_limit

    @staticmethod
    def _next_stream_offset(data: list[dict[str, Any]], page_limit: int, current_offset: int) -> int | None:
        if not data or len(data) < page_limit:
            return None
        return current_offset + len(data)

    def _prepare_call_args(
        self,
        id: ResourceId | None,
        data: PayloadType,
        action_id: ResourceId | None,
        headers: HeadersMapping | None,
        kwargs: dict[str, Any],
    ) -> tuple[str, RequestHeaders, PayloadType]:
        merged_headers, prepared_data = prepare_call_payload_and_headers(self._name_lower, data, headers, kwargs)
        url = self._build_url(id_val=id, action_id=action_id)
        return url, merged_headers, prepared_data

    def _validate_required_id(self, id: ResourceId, action: str = "delete") -> None:
        if id is None or isinstance(id, bool) or (isinstance(id, str) and not id.strip()):
            msg = f"{self.__class__.__name__}.{action}() requires a non-empty, non-boolean resource 'id'."
            raise ValueError(msg)

    def _validate_delete_id(self, id: ResourceId) -> None:
        self._validate_required_id(id, "delete")


class Endpoint(BaseEndpoint):
    """Represents a specific Mailjet REST resource path for synchronous requests."""

    __slots__ = ()
    client: _SyncClientProtocol

    def __call__(
        self,
        method: HttpMethod = "GET",
        id: ResourceId | None = None,
        data: PayloadType = None,
        filters: QueryFilters | None = None,
        action_id: ResourceId | None = None,
        timeout: TimeoutType = None,
        headers: HeadersMapping | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        """Execute an HTTP request against the constructed endpoint.

        Returns:
            requests.Response: Resulting synchronous HTTP response.
        """
        url, merged_headers, prepared_data = self._prepare_call_args(id, data, action_id, headers, kwargs)
        return self.client.api_call(
            method=method,
            url=url,
            headers=merged_headers,
            data=prepared_data,
            filters=filters,
            timeout=timeout,
            **kwargs,
        )

    def get(
        self,
        id: ResourceId | None = None,
        filters: QueryFilters | None = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        """Perform a synchronous GET request on this endpoint.

        Returns:
            requests.Response: Resulting HTTP response.
        """
        return self(method="GET", id=id, filters=filters, action_id=action_id, headers=headers, **kwargs)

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
    ) -> Generator[dict[str, Any], None, None]:
        """Paginate synchronously over GET requests yielding resource dictionaries.

        Yields:
            dict[str, Any]: Individual resource objects from paginated ``Data`` arrays.
        """
        current_filters, next_offset = _init_stream_state(self, method, filters, chunk_size, max_items)
        yielded = 0
        while next_offset is not None:
            page_filters, page_limit = self._prepare_stream_page(
                current_filters, next_offset, chunk_size, max_items, yielded
            )
            response = self.get(id=id, filters=page_filters, action_id=action_id, **kwargs)
            page_slice, yielded, next_offset = _consume_stream_page(
                self, response, page_limit, next_offset, max_items, yielded
            )
            yield from page_slice

    def create(
        self,
        data: PayloadType = None,
        id: ResourceId | None = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        ensure_ascii: bool | None = None,
        data_encoding: str | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        """Perform a synchronous POST request to create a resource.

        Returns:
            requests.Response: Resulting HTTP response.
        """
        return self(
            method="POST",
            id=id,
            data=data,
            action_id=action_id,
            headers=headers,
            ensure_ascii=ensure_ascii,
            data_encoding=data_encoding,
            **kwargs,
        )

    def update(
        self,
        id: ResourceId | None = None,
        data: PayloadType = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        ensure_ascii: bool | None = None,
        data_encoding: str | None = None,
        **kwargs: Any,
    ) -> requests.Response:
        """Perform a synchronous PUT request to update a resource.

        Returns:
            requests.Response: Resulting HTTP response.
        """
        return self(
            method="PUT",
            id=id,
            data=data,
            action_id=action_id,
            headers=headers,
            ensure_ascii=ensure_ascii,
            data_encoding=data_encoding,
            **kwargs,
        )

    def delete(self, id: ResourceId, action_id: ResourceId | None = None, **kwargs: Any) -> requests.Response:
        """Perform a synchronous DELETE request to remove a resource.

        Returns:
            requests.Response: Resulting HTTP response.
        """
        self._validate_delete_id(id)
        return self(method="DELETE", id=id, action_id=action_id, **kwargs)


class AsyncEndpoint(BaseEndpoint):
    """Represents a specific Mailjet REST resource path for asynchronous requests."""

    __slots__ = ()
    client: _AsyncClientProtocol

    async def __call__(
        self,
        method: HttpMethod = "GET",
        id: ResourceId | None = None,
        data: PayloadType = None,
        filters: QueryFilters | None = None,
        action_id: ResourceId | None = None,
        timeout: TimeoutType = None,
        headers: HeadersMapping | None = None,
        **kwargs: Any,
    ) -> httpx2.Response:
        """Execute an asynchronous HTTP request against the constructed endpoint.

        Returns:
            httpx2.Response: Resulting asynchronous HTTP response.
        """
        url, merged_headers, prepared_data = self._prepare_call_args(id, data, action_id, headers, kwargs)
        return await self.client.api_call(
            method=method,
            url=url,
            headers=merged_headers,
            data=prepared_data,
            filters=filters,
            timeout=timeout,
            **kwargs,
        )

    async def get(
        self,
        id: ResourceId | None = None,
        filters: QueryFilters | None = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        **kwargs: Any,
    ) -> httpx2.Response:
        """Perform an asynchronous GET request on this endpoint.

        Returns:
            httpx2.Response: Resulting HTTP response.
        """
        return await self(method="GET", id=id, filters=filters, action_id=action_id, headers=headers, **kwargs)

    async def stream(
        self,
        id: ResourceId | None = None,
        filters: QueryFilters | None = None,
        action_id: ResourceId | None = None,
        chunk_size: int = 1000,
        method: HttpMethod = "GET",
        *,
        max_items: int | None = None,
        **kwargs: Any,
    ) -> AsyncGenerator[dict[str, Any], None]:
        """Paginate asynchronously over GET requests yielding resource dictionaries.

        Yields:
            dict[str, Any]: Individual resource objects from paginated ``Data`` arrays.
        """
        current_filters, next_offset = _init_stream_state(self, method, filters, chunk_size, max_items)
        yielded = 0
        while next_offset is not None:
            page_filters, page_limit = self._prepare_stream_page(
                current_filters, next_offset, chunk_size, max_items, yielded
            )
            response = await self.get(id=id, filters=page_filters, action_id=action_id, **kwargs)
            page_slice, yielded, next_offset = _consume_stream_page(
                self, response, page_limit, next_offset, max_items, yielded
            )
            for item in page_slice:
                yield item

    async def create(
        self,
        data: PayloadType = None,
        id: ResourceId | None = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        ensure_ascii: bool | None = None,
        data_encoding: str | None = None,
        **kwargs: Any,
    ) -> httpx2.Response:
        """Perform an asynchronous POST request to create a resource.

        Returns:
            httpx2.Response: Resulting HTTP response.
        """
        return await self(
            method="POST",
            id=id,
            data=data,
            action_id=action_id,
            headers=headers,
            ensure_ascii=ensure_ascii,
            data_encoding=data_encoding,
            **kwargs,
        )

    async def update(
        self,
        id: ResourceId | None = None,
        data: PayloadType = None,
        action_id: ResourceId | None = None,
        headers: HeadersMapping | None = None,
        ensure_ascii: bool | None = None,
        data_encoding: str | None = None,
        **kwargs: Any,
    ) -> httpx2.Response:
        """Perform an asynchronous PUT request to update a resource.

        Returns:
            httpx2.Response: Resulting HTTP response.
        """
        return await self(
            method="PUT",
            id=id,
            data=data,
            action_id=action_id,
            headers=headers,
            ensure_ascii=ensure_ascii,
            data_encoding=data_encoding,
            **kwargs,
        )

    async def delete(self, id: ResourceId, action_id: ResourceId | None = None, **kwargs: Any) -> httpx2.Response:
        """Perform an asynchronous DELETE request to remove a resource.

        Returns:
            httpx2.Response: Resulting HTTP response.
        """
        self._validate_delete_id(id)
        return await self(method="DELETE", id=id, action_id=action_id, **kwargs)


_LEGACY_ENDPOINT_LOADERS: dict[str, Any] = {
    "DEPRECATION_ADVISORY": ("routes", "DEPRECATION_ADVISORY"),
    "HttpMethod": ("types", "HttpMethod"),
    "PayloadType": ("types", "PayloadType"),
    "ROUTE_MAP": ("routes", "ROUTE_MAP"),
    "SecurityGuard": ("guardrails", "SecurityGuard"),
    "TimeoutType": ("types", "TimeoutType"),
    "_JSON_HEADERS": ("types", "_JSON_HEADERS"),
    "_TEXT_HEADERS": ("types", "_TEXT_HEADERS"),
    "json": ("stdlib_json", None),
    "warnings": ("stdlib_warnings", None),
}


_lazy_attr_lock = threading.RLock()


def __getattr__(name: str) -> Any:
    """Resolve legacy v1.9.1 module-level attributes extracted into routing/types/routes.

    Returns:
        Any: Resolved module or symbol matching v1.9.1 ``mailjet_rest.endpoint`` attributes.
    """
    with _lazy_attr_lock:
        mod_ns = sys.modules[__name__].__dict__
        if name in mod_ns:
            return mod_ns[name]
    spec = _LEGACY_ENDPOINT_LOADERS.get(name)
    if spec is None:
        msg = f"module {__name__!r} has no attribute {name!r}"
        raise AttributeError(msg)
    source, attr = spec
    val: Any
    if source == "routes":
        from mailjet_rest.routes import DEPRECATION_ADVISORY, ROUTE_MAP  # ruff: ignore[import-outside-top-level]

        val = {"DEPRECATION_ADVISORY": DEPRECATION_ADVISORY, "ROUTE_MAP": ROUTE_MAP}[attr]
    elif source == "types":
        from mailjet_rest.types import (  # ruff: ignore[import-outside-top-level]
            _JSON_HEADERS,
            _TEXT_HEADERS,
            HttpMethod,
            PayloadType,
            TimeoutType,
        )

        val = {
            "HttpMethod": HttpMethod,
            "PayloadType": PayloadType,
            "TimeoutType": TimeoutType,
            "_JSON_HEADERS": _JSON_HEADERS,
            "_TEXT_HEADERS": _TEXT_HEADERS,
        }[attr]
    elif source == "guardrails":
        from mailjet_rest.utils.guardrails import SecurityGuard  # ruff: ignore[import-outside-top-level]

        val = SecurityGuard
    elif source == "stdlib_json":
        import json as stdlib_json  # ruff: ignore[import-outside-top-level]

        val = stdlib_json
    else:
        import warnings as stdlib_warnings  # ruff: ignore[import-outside-top-level]

        val = stdlib_warnings
    with _lazy_attr_lock:
        return sys.modules[__name__].__dict__.setdefault(name, val)
