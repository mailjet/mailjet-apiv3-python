"""Unit parity tests over all 114 OpenAPI paths and 177 operations across Email, Content, and GDPR APIs."""

from __future__ import annotations

import asyncio
import json
import re
import warnings
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest

from mailjet_rest import AsyncClient, Client, MockMailjetClient
from mailjet_rest._httpx_compat import HAS_HTTPX2


MANIFEST_PATH = Path(__file__).resolve().parents[2] / "integration" / "fixtures" / "openapi_operations_manifest.json"
_MANIFEST: dict[str, Any] = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _norm_path(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "{param}", path.rstrip("/"))


def _select_preferred_route(openapi_path: str) -> tuple[str, dict[str, Any]]:
    contracts: dict[str, dict[str, Any]] = _MANIFEST["route_contracts"]
    candidates = [(name, c) for name, c in contracts.items() if openapi_path in c["openapi_paths"]]
    assert candidates, f"OpenAPI path has no mapped SDK route: {openapi_path}"
    candidates.sort(
        key=lambda item: (
            item[1]["deprecated_replacement"] is not None,
            openapi_path.startswith("/v1/") and item[1]["version"] != "v1",
            item[0],
        )
    )
    return candidates[0]


def _build_all_177_operations() -> list[tuple[str, str, str, str, dict[str, Any]]]:
    all_specs: list[tuple[str, list[str]]] = [
        *[(p, meta["methods"]) for p, meta in _MANIFEST["openapi_mailjet_paths"].items()],
        *[(p, meta["methods"]) for p, meta in _MANIFEST["openapi_passport_paths"].items()],
    ]
    method_map = {"get": "get", "post": "create", "put": "update", "delete": "delete"}
    operations: list[tuple[str, str, str, str, dict[str, Any]]] = []

    for openapi_path, methods in all_specs:
        route_name, contract = _select_preferred_route(openapi_path)
        route_tpl = contract["path"]
        oa_params = re.findall(r"\{[^}]+\}", openapi_path)

        kwargs: dict[str, Any] = {}
        if "{id}" in route_tpl:
            kwargs["id"] = 123
            if "{action_id}" in route_tpl:
                kwargs["action_id"] = "image:png" if "images" in openapi_path else "P"
            elif len(oa_params) >= 2:
                kwargs["action_id"] = 456
        elif len(oa_params) == 1:
            kwargs["id"] = 123

        for http_method in methods:
            sdk_method_name = method_map[http_method]
            call_kwargs = dict(kwargs)
            if sdk_method_name in {"create", "update"}:
                call_kwargs["data"] = {}
            operations.append((openapi_path, http_method, route_name, sdk_method_name, call_kwargs))

    return operations


ALL_114_PATHS: list[str] = [
    *_MANIFEST["openapi_mailjet_paths"].keys(),
    *_MANIFEST["openapi_passport_paths"].keys(),
]
ALL_177_OPERATIONS = _build_all_177_operations()


def test_openapi_manifest_totals() -> None:
    """Manifest contains 114 unique paths (99 Email/Content + 15 Passport/GDPR) and 177 operations."""
    assert len(ALL_114_PATHS) == 114
    assert len(set(ALL_114_PATHS)) == 114
    assert len(ALL_177_OPERATIONS) == 177


@pytest.mark.parametrize(
    ("openapi_path", "http_method", "route_name", "sdk_method_name", "call_kwargs"),
    ALL_177_OPERATIONS,
    ids=[f"{m.upper()} {p}" for p, m, _, _, _ in ALL_177_OPERATIONS],
)
def test_openapi_177_operations_url_dry_run_and_mock_parity(
    openapi_path: str,
    http_method: str,
    route_name: str,
    sdk_method_name: str,
    call_kwargs: dict[str, Any],
) -> None:
    """Every OpenAPI operation resolves its exact path, executes dry_run Client, and matches MockMailjetClient."""
    with Client(auth=("pub", "priv"), dry_run=True) as sync_client, warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ep = getattr(sync_client, route_name)
        built_url = ep._build_url(
            id_val=call_kwargs.get("id"),
            action_id=call_kwargs.get("action_id"),
        )
        parsed = urlparse(built_url)
        normalized_path = re.sub(r"/(?:123|456|P|image%3Apng)(?=/|$)", "/{param}", parsed.path)
        assert normalized_path == _norm_path(openapi_path)

        if http_method in {"post", "put", "delete"}:
            dry_resp = getattr(ep, sdk_method_name)(**call_kwargs)
            assert dry_resp.status_code == 200

    with MockMailjetClient() as mock_client:
        mock_ep = getattr(mock_client, route_name)
        mock_resp = getattr(mock_ep, sdk_method_name)(**call_kwargs)
        assert mock_resp.status_code == 200
        assert mock_client.last_request is not None
        assert mock_client.last_request["endpoint"] == route_name
        assert mock_client.last_request["method"] == http_method.upper()


@pytest.mark.skipif(not HAS_HTTPX2, reason="httpx2 is not installed")
def test_openapi_177_operations_async_url_and_dry_run_parity() -> None:
    """AsyncClient resolves all 114 paths and executes dry_run mutating operations across all 177 ops."""

    async def _run() -> None:
        async with AsyncClient(auth=("pub", "priv"), dry_run=True) as async_client:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                for openapi_path, http_method, route_name, sdk_method_name, call_kwargs in ALL_177_OPERATIONS:
                    aep = getattr(async_client, route_name)
                    built_url = aep._build_url(
                        id_val=call_kwargs.get("id"),
                        action_id=call_kwargs.get("action_id"),
                    )
                    parsed = urlparse(built_url)
                    normalized_path = re.sub(r"/(?:123|456|P|image%3Apng)(?=/|$)", "/{param}", parsed.path)
                    assert normalized_path == _norm_path(openapi_path)

                    if http_method in {"post", "put", "delete"}:
                        dry_resp = await getattr(aep, sdk_method_name)(**call_kwargs)
                        assert dry_resp.status_code == 200

    asyncio.run(_run())
