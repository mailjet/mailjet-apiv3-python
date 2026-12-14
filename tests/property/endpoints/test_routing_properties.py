"""Property-based tests for Mailjet SDK URL Routing, Traversal Guards, and Sanitization.

Powered by Hypothesis.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import warnings
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from hypothesis import given, settings, strategies as st

from mailjet_rest._httpx_compat import HAS_HTTPX2
from mailjet_rest.client import AsyncClient, Client
from mailjet_rest.endpoint import Endpoint
from mailjet_rest.utils.guardrails import SecurityGuard
from mailjet_rest.utils.routing import cast_query_param


_SURROGATE_BLACKLIST: tuple[Literal["Cs"]] = ("Cs",)


@lru_cache(maxsize=1)
def _load_openapi_operations() -> tuple[tuple[str, str, dict[str, Any]], ...]:
    manifest_path = (
        Path(__file__).resolve().parents[2] / "integration" / "fixtures" / "openapi_operations_manifest.json"
    )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    contracts: dict[str, dict[str, Any]] = manifest["route_contracts"]
    all_ops: list[tuple[str, str, dict[str, Any]]] = []
    for spec_key in ("openapi_mailjet_paths", "openapi_passport_paths"):
        for oa_path, meta in manifest[spec_key].items():
            candidates = [(n, c) for n, c in contracts.items() if oa_path in c["openapi_paths"]]
            candidates.sort(
                key=lambda item: (
                    item[1]["deprecated_replacement"] is not None,
                    oa_path.startswith("/v1/") and item[1]["version"] != "v1",
                    item[0],
                )
            )
            route_name, contract = candidates[0]
            all_ops.extend((route_name, method, contract) for method in meta["methods"])
    return tuple(all_ops)


@settings(max_examples=500)
@given(segment=st.one_of(st.text(), st.integers(), st.floats(allow_nan=False), st.none()))
def test_property_segment_sanitization(segment: Any) -> None:
    """INVARIANT: The segment sanitizer must mathematically guarantee the absence of traversal vectors."""
    with contextlib.suppress(ValueError, TypeError):
        clean_segment = SecurityGuard.sanitize_segment(segment)
        assert isinstance(clean_segment, str)
        assert "." not in clean_segment
        assert "\n" not in clean_segment
        assert "\r" not in clean_segment
        if segment is None:
            assert clean_segment == ""


@settings(max_examples=400)
@given(
    endpoint_name=st.text(min_size=1, alphabet=st.characters(blacklist_categories=_SURROGATE_BLACKLIST)),
    id_val=st.one_of(
        st.integers(), st.text(alphabet=st.characters(blacklist_categories=_SURROGATE_BLACKLIST)), st.none()
    ),
    action_id=st.one_of(
        st.integers(), st.text(alphabet=st.characters(blacklist_categories=_SURROGATE_BLACKLIST)), st.none()
    ),
)
def test_property_endpoint_build_url_resilience(endpoint_name: str, id_val: Any, action_id: Any) -> None:
    """INVARIANT: _build_url must securely map any random inputs to a safe URL without internal exceptions."""
    client = Client(auth=("a", "b"))
    endpoint = Endpoint(client=client, name=endpoint_name)

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            url = endpoint._build_url(id_val=id_val, action_id=action_id)
        parsed_url = urlparse(url)
        assert parsed_url.scheme == "https"
        assert parsed_url.netloc == "api.mailjet.com"
        assert parsed_url.path.startswith("/")

        # Verify Headers are generated successfully
        headers = endpoint._build_headers()
        assert isinstance(headers, dict)
    except ValueError:
        # ValueErrors from missing required URI params (e.g. {id} format templates) or Traversal protections are safe
        pass


@settings(max_examples=500)
@given(route_name=st.text(min_size=3, max_size=15, alphabet=st.characters(blacklist_categories=("Cs", "Z"))))
def test_property_difflib_dynamic_routing_resilience(route_name: str) -> None:
    """INVARIANT: Random strings that are not >80% similar to existing endpoints
    must successfully fallback to dynamic Endpoint creation without raising
    a difflib typo AttributeError.
    """
    client = Client(auth=("test", "test"), version="v3")

    try:
        # We rename 'endpoint' to 'attr' since it might be a native class property
        attr = getattr(client, route_name)

        # Only assert .name if the returned attribute is actually an Endpoint
        if isinstance(attr, Endpoint):
            assert attr.name == route_name

    except AttributeError as e:
        if route_name.startswith("_"):
            assert "object has no attribute" in str(e)
        else:
            assert "has no endpoint or attribute" in str(e)


@settings(max_examples=500)
@given(
    id_val=st.text(),
    action_id=st.text(alphabet=st.characters(blacklist_categories=_SURROGATE_BLACKLIST)),
)
def test_property_url_traversal_prevention(id_val: Any, action_id: Any) -> None:
    r"""INVARIANT: No matter what malicious string is passed as an ID or Action,
    the resulting URL must never contain unencoded directory traversals.
    """
    with contextlib.suppress(ValueError):
        client = Client(auth=("test", "test"), version="v3")
        endpoint = Endpoint(name="contact", client=client)

        url = endpoint._build_url(id_val=id_val, action_id=action_id)

        base_len = len("https://api.mailjet.com/v3/REST/contact")
        suffix = url[base_len:]

        assert "../" not in suffix
        assert "..\\" not in suffix
        assert "\x00" not in suffix


@settings(max_examples=200, deadline=None)
@given(
    op_index=st.integers(min_value=0, max_value=176),
    param_suffix=st.text(min_size=1, max_size=12, alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-"),
    filter_limit=st.integers(min_value=1, max_value=1000),
)
def test_property_openapi_177_operations_url_and_sync_async_parity(
    op_index: int,
    param_suffix: str,
    filter_limit: int,
) -> None:
    """INVARIANT: Every OpenAPI manifest operation builds identical, valid HTTPS URLs on Client and AsyncClient."""
    all_ops = _load_openapi_operations()
    route_name, _method, contract = all_ops[op_index % len(all_ops)]
    id_val = param_suffix if "{id}" in contract["path"] else None
    action_id = f"act_{param_suffix}" if "{action_id}" in contract["path"] else None
    assert cast_query_param(0, [str(filter_limit)]) == filter_limit

    with Client(auth=("pub", "priv")) as sync_client, warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        sync_ep = getattr(sync_client, route_name)
        sync_url = sync_ep._build_url(id_val=id_val, action_id=action_id)
        parsed = urlparse(sync_url)
        assert parsed.scheme == "https"
        assert parsed.netloc == "api.mailjet.com"

        if HAS_HTTPX2:
            async_client = AsyncClient(auth=("pub", "priv"))
            try:
                async_ep = getattr(async_client, route_name)
                async_url = async_ep._build_url(id_val=id_val, action_id=action_id)
                assert sync_url == async_url
            finally:
                asyncio.run(async_client.aclose())
