"""Mailjet REST API Python Wrapper."""

from __future__ import annotations

import importlib
import threading
from typing import TYPE_CHECKING, Any, Final

from mailjet_rest.utils.version import resolve_lazy_attr


if TYPE_CHECKING:
    from mailjet_rest._httpx_compat import HAS_HTTPX2
    from mailjet_rest.client import AsyncClient, Client, Config
    from mailjet_rest.endpoint import AsyncEndpoint, Endpoint
    from mailjet_rest.errors import (
        ActionDeniedError,
        ApiError,
        ApiRateLimitError,
        AuthorizationError,
        CriticalApiError,
        DoesNotExistError,
        MailjetApiError,
        MailjetAuthError,
        MailjetNetworkError,
        TimeoutError,  # ruff: ignore[builtin-import-shadowing]
        ValidationError,
    )
    from mailjet_rest.testing import MockEndpoint, MockMailjetClient, MockResponse
    from mailjet_rest.utils.version import get_version
    from mailjet_rest.webhooks import (
        MAX_WEBHOOK_PAYLOAD_BYTES,
        WebhookEvent,
        WebhookEventPayload,
        WebhookVerificationError,
        parse_webhook_batch,
        parse_webhook_event,
        verify_webhook_payload,
        verify_webhook_signature,
    )

    __version__: str


_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "ActionDeniedError": ("mailjet_rest.errors", "ActionDeniedError"),
    "ApiError": ("mailjet_rest.errors", "ApiError"),
    "ApiRateLimitError": ("mailjet_rest.errors", "ApiRateLimitError"),
    "AsyncClient": ("mailjet_rest.client", "AsyncClient"),
    "AsyncEndpoint": ("mailjet_rest.endpoint", "AsyncEndpoint"),
    "AuthorizationError": ("mailjet_rest.errors", "AuthorizationError"),
    "Client": ("mailjet_rest.client", "Client"),
    "Config": ("mailjet_rest.client", "Config"),
    "CriticalApiError": ("mailjet_rest.errors", "CriticalApiError"),
    "DoesNotExistError": ("mailjet_rest.errors", "DoesNotExistError"),
    "Endpoint": ("mailjet_rest.endpoint", "Endpoint"),
    "HAS_HTTPX2": ("mailjet_rest._httpx_compat", "HAS_HTTPX2"),
    "MAX_WEBHOOK_PAYLOAD_BYTES": ("mailjet_rest.webhooks", "MAX_WEBHOOK_PAYLOAD_BYTES"),
    "MailjetApiError": ("mailjet_rest.errors", "MailjetApiError"),
    "MailjetAuthError": ("mailjet_rest.errors", "MailjetAuthError"),
    "MailjetNetworkError": ("mailjet_rest.errors", "MailjetNetworkError"),
    "MockEndpoint": ("mailjet_rest.testing", "MockEndpoint"),
    "MockMailjetClient": ("mailjet_rest.testing", "MockMailjetClient"),
    "MockResponse": ("mailjet_rest.testing", "MockResponse"),
    "TimeoutError": ("mailjet_rest.errors", "TimeoutError"),
    "ValidationError": ("mailjet_rest.errors", "ValidationError"),
    "WebhookEvent": ("mailjet_rest.webhooks", "WebhookEvent"),
    "WebhookEventPayload": ("mailjet_rest.webhooks", "WebhookEventPayload"),
    "WebhookVerificationError": ("mailjet_rest.webhooks", "WebhookVerificationError"),
    "get_version": ("mailjet_rest.utils.version", "get_version"),
    "parse_webhook_batch": ("mailjet_rest.webhooks", "parse_webhook_batch"),
    "parse_webhook_event": ("mailjet_rest.webhooks", "parse_webhook_event"),
    "verify_webhook_payload": ("mailjet_rest.webhooks", "verify_webhook_payload"),
    "verify_webhook_signature": ("mailjet_rest.webhooks", "verify_webhook_signature"),
}

__all__ = [
    "HAS_HTTPX2",
    "MAX_WEBHOOK_PAYLOAD_BYTES",
    "ActionDeniedError",
    "ApiError",
    "ApiRateLimitError",
    "AsyncClient",
    "AsyncEndpoint",
    "AuthorizationError",
    "Client",
    "Config",
    "CriticalApiError",
    "DoesNotExistError",
    "Endpoint",
    "MailjetApiError",
    "MailjetAuthError",
    "MailjetNetworkError",
    "MockEndpoint",
    "MockMailjetClient",
    "MockResponse",
    "TimeoutError",
    "ValidationError",
    "WebhookEvent",
    "WebhookEventPayload",
    "WebhookVerificationError",
    "get_version",
    "parse_webhook_batch",
    "parse_webhook_event",
    "verify_webhook_payload",
    "verify_webhook_signature",
]


_ALLOWED_SUBMODULES: Final[frozenset[str]] = frozenset(
    {
        "mailjet_rest._httpx_compat",
        "mailjet_rest._json",
        "mailjet_rest.builders",
        "mailjet_rest.client",
        "mailjet_rest.config",
        "mailjet_rest.endpoint",
        "mailjet_rest.errors",
        "mailjet_rest.routes",
        "mailjet_rest.testing",
        "mailjet_rest.types",
        "mailjet_rest.utils",
        "mailjet_rest.utils.version",
        "mailjet_rest.webhooks",
    }
)

_LAZY_SUBMODULES: frozenset[str] = frozenset(
    {
        "builders",
        "client",
        "config",
        "endpoint",
        "errors",
        "routes",
        "testing",
        "types",
        "utils",
        "webhooks",
    }
)

_LAZY_LOCK: Final = threading.RLock()


def _import_known_submodule(module_name: str) -> Any:
    """Import an allowlisted internal submodule using string literals only.

    Returns:
        Any: The imported internal submodule object.

    Raises:
        ImportError: If ``module_name`` is not in the allowlist.
    """
    if module_name not in _ALLOWED_SUBMODULES:
        msg = f"Disallowed lazy submodule: {module_name!r}"
        raise ImportError(msg)
    return importlib.import_module(  # nosemgrep: python.lang.security.audit.non-literal-import.non-literal-import
        module_name
    )


def __getattr__(name: str) -> Any:
    """Resolve top-level SDK exports and submodules lazily via PEP 562.

    Returns:
        Any: The resolved class, function, submodule, or version string.

    Raises:
        AttributeError: If ``name`` is not a known lazy export or submodule.
    """
    if name == "__version__":
        return resolve_lazy_attr(
            globals(),
            _LAZY_LOCK,
            name,
            lambda: _import_known_submodule("mailjet_rest.utils.version").get_version(),
        )

    if name in _LAZY_SUBMODULES:
        return resolve_lazy_attr(
            globals(),
            _LAZY_LOCK,
            name,
            lambda: _import_known_submodule(f"mailjet_rest.{name}"),
        )

    target = _LAZY_EXPORTS.get(name)
    if target is None:
        msg = f"module 'mailjet_rest' has no attribute {name!r}"
        raise AttributeError(msg)

    module_name, attr_name = target
    return resolve_lazy_attr(
        globals(),
        _LAZY_LOCK,
        name,
        lambda: getattr(_import_known_submodule(module_name), attr_name),
    )


def __dir__() -> list[str]:
    """Return top-level exports including lazy attributes for introspection tools.

    Returns:
        list[str]: Sorted list of exposed attributes.
    """
    return sorted({*globals(), *__all__, "__version__"})
