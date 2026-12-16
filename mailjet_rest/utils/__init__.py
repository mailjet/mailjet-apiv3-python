"""Utility subpackage for security guardrails, transport TLS, retries, routing, telemetry, and versioning.

Modules:
    - filesystem_security: Attachment path traversal and multipart filename/header validation.
    - guardrails: Centralized OWASP API security guardrails and redacting log filter.
    - html_guard: Lazy HTML XSS and tag-bomb parser checks.
    - retry: Full-jitter retry policy, Retry-After parsing, and stream pointer reset helpers.
    - routing: Stateless endpoint URL resolution, query casting, and pagination helpers.
    - telemetry: Sanitized API trace extraction and lifecycle response logging.
    - transport_security: Hardened TLS 1.2+ SSLContext caching, keep-alive adapter, and SecretAuth.
    - version: Package semantic version parsing and normalization.
"""

from __future__ import annotations

import importlib
import threading
from typing import TYPE_CHECKING, Any, Final

from mailjet_rest.utils import version as _version


if TYPE_CHECKING:
    from mailjet_rest.utils import (
        filesystem_security as filesystem_security,
        guardrails as guardrails,
        html_guard as html_guard,
        retry as retry,
        routing as routing,
        telemetry as telemetry,
        transport_security as transport_security,
        version as version,
    )

_UTIL_SUBMODULES: Final[frozenset[str]] = frozenset(
    {
        "filesystem_security",
        "guardrails",
        "html_guard",
        "retry",
        "routing",
        "telemetry",
        "transport_security",
        "version",
    }
)
_LAZY_LOCK: Final = threading.RLock()


def __getattr__(name: str) -> Any:
    """Resolve utility submodules lazily via PEP 562.

    Returns:
        Any: Imported ``mailjet_rest.utils.<name>`` submodule.

    Raises:
        AttributeError: If ``name`` is not a known utility submodule.
    """
    if name not in _UTIL_SUBMODULES:
        msg = f"module {__name__!r} has no attribute {name!r}"
        raise AttributeError(msg)
    return _version.resolve_lazy_attr(
        globals(),
        _LAZY_LOCK,
        name,
        lambda: importlib.import_module(  # nosemgrep: python.lang.security.audit.non-literal-import.non-literal-import
            f"mailjet_rest.utils.{name}"
        ),
    )
