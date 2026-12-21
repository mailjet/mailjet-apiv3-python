"""1.x SemVer non-breaking surface compatibility gate against the v1.11.0 contract."""

from __future__ import annotations

import argparse
import dataclasses
import importlib
import importlib.util
import inspect
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final


if TYPE_CHECKING:
    from collections.abc import Callable, Mapping


REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

_MODULE_LOADERS: Final[dict[str, Callable[[], Any]]] = {
    "mailjet_rest": lambda: importlib.import_module("mailjet_rest"),
    "mailjet_rest.builders": lambda: importlib.import_module("mailjet_rest.builders"),
    "mailjet_rest.client": lambda: importlib.import_module("mailjet_rest.client"),
    "mailjet_rest.config": lambda: importlib.import_module("mailjet_rest.config"),
    "mailjet_rest.endpoint": lambda: importlib.import_module("mailjet_rest.endpoint"),
    "mailjet_rest.errors": lambda: importlib.import_module("mailjet_rest.errors"),
    "mailjet_rest.routes": lambda: importlib.import_module("mailjet_rest.routes"),
    "mailjet_rest.testing": lambda: importlib.import_module("mailjet_rest.testing"),
    "mailjet_rest.types": lambda: importlib.import_module("mailjet_rest.types"),
    "mailjet_rest.webhooks": lambda: importlib.import_module("mailjet_rest.webhooks"),
}


def _mod(name: str) -> Any:
    return _MODULE_LOADERS[name]()


EXPECTED_PUBLIC_EXPORTS: Final[frozenset[str]] = frozenset(
    {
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
    }
)
EXPECTED_BUILDER_EXPORTS: Final[frozenset[str]] = frozenset(
    {"ChunkedStreamer", "MessageBuilder", "SendPayloadBuilder", "TemplateContentBuilder"}
)
EXPECTED_LAZY_SUBMODULES: Final[frozenset[str]] = frozenset(
    {"builders", "client", "config", "endpoint", "errors", "routes", "testing", "types", "utils", "webhooks"}
)
EXPECTED_V1110_ROUTES: Final[frozenset[str]] = frozenset(
    {
        "apikey",
        "apikeyaccess",
        "apikeytotals",
        "batch",
        "batchjob",
        "batchjob_csverror",
        "bouncestatistics",
        "campaign",
        "campaigndraft",
        "campaigndraft_detailcontent",
        "campaigndraft_schedule",
        "campaigndraft_send",
        "campaigndraft_status",
        "campaigndraft_test",
        "campaigngraphstatistics",
        "campaignoverview",
        "campaignstatistics",
        "clickstatistics",
        "contact",
        "contact_getcontactslists",
        "contact_managecontactslists",
        "contact_managemanycontacts",
        "contactdata",
        "contactfilter",
        "contactmetadata",
        "contacts",
        "contactslist",
        "contactslist_csvdata",
        "contactslist_importlist",
        "contactslist_managecontact",
        "contactslist_managemanycontacts",
        "contactslist_verify",
        "contactslistsignup",
        "contactstatistics",
        "csvimport",
        "data_images",
        "data_images_by_type",
        "dns",
        "dns_check",
        "domainstatistics",
        "eventcallbackurl",
        "geostatistics",
        "graphstatistics",
        "images",
        "labels",
        "listrecipient",
        "listrecipientstatistics",
        "liststatistics",
        "message",
        "messagehistory",
        "messageinformation",
        "messagesentstatistics",
        "messagestate",
        "messagestatistics",
        "metasender",
        "myprofile",
        "newsletter",
        "newsletter_detailcontent",
        "newsletter_schedule",
        "newsletter_send",
        "newsletter_status",
        "newsletter_test",
        "openinformation",
        "openstatistics",
        "parseroute",
        "send",
        "send_v31",
        "sender",
        "sender_validate",
        "senderstatistics",
        "statcounters",
        "statistics_linkClick",
        "statistics_recipientEsp",
        "template",
        "template_content_by_type",
        "template_contents",
        "template_contents_lock",
        "template_contents_publish",
        "template_contents_unlock",
        "template_detailcontent",
        "template_update",
        "templates",
        "templates_contents",
        "tokens",
        "toplinkclicked",
        "user",
        "useragentstatistics",
        "v1_templates",
        "webhook",
    }
)
EXPECTED_SLOTTED_CLASS_NAMES: Final[tuple[str, ...]] = (
    "BaseClient",
    "Client",
    "AsyncClient",
    "BaseEndpoint",
    "Endpoint",
    "AsyncEndpoint",
    "Config",
    "MockMailjetClient",
    "MockEndpoint",
    "MockResponse",
)
EXPECTED_STUB_FILES: Final[tuple[str, ...]] = ("__init__.pyi", "client.pyi", "endpoint.pyi", "py.typed")

_ENDPOINT_VERB_SPECS: Final[tuple[tuple[str, tuple[str, ...]], ...]] = (
    ("__call__", ("self", "method", "id", "data", "filters", "action_id", "timeout", "headers")),
    ("get", ("self", "id", "filters", "action_id", "headers")),
    ("create", ("self", "data", "id", "action_id", "headers", "ensure_ascii", "data_encoding")),
    ("update", ("self", "id", "data", "action_id", "headers", "ensure_ascii", "data_encoding")),
    ("delete", ("self", "id", "action_id")),
    ("stream", ("self", "id", "filters", "action_id", "chunk_size", "method", "max_items")),
)
_CONFIG_PARAMS: Final[tuple[str, ...]] = (
    "version",
    "api_url",
    "user_agent",
    "timeout",
    "dry_run",
    "enable_security_audit",
    "verify",
    "auto_idempotency_mode",
    "pool_connections",
    "pool_maxsize",
    "warn_unclosed",
    "max_retries",
    "trust_env",
    "ssl_context",
)
_EXCEPTION_PARENTS: Final[dict[str, tuple[str, ...]]] = {
    "ApiError": ("Exception",),
    "MailjetNetworkError": ("ApiError",),
    "MailjetApiError": ("ApiError",),
    "MailjetAuthError": ("MailjetApiError", "ApiError"),
    "TimeoutError": ("MailjetNetworkError", "ApiError"),
    "CriticalApiError": ("MailjetNetworkError", "ApiError"),
    "AuthorizationError": ("MailjetAuthError", "MailjetApiError", "ApiError"),
    "ActionDeniedError": ("MailjetAuthError", "MailjetApiError", "ApiError"),
    "DoesNotExistError": ("MailjetApiError", "ApiError"),
    "ValidationError": ("MailjetApiError", "ApiError"),
    "ApiRateLimitError": ("MailjetApiError", "ApiError"),
}


@dataclasses.dataclass(frozen=True, slots=True)
class SemVerFinding:
    """Single SemVer 1.x compatibility violation."""

    surface: str
    symbol: str
    message: str


@dataclasses.dataclass(frozen=True, slots=True)
class SemVerReport:
    """Structured SemVer 1.x surface audit report."""

    ok: bool
    surfaces: dict[str, bool]
    findings: list[SemVerFinding]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report to a JSON-compatible dictionary.

        Returns:
            dict[str, Any]: JSON-serializable summary of all checked surfaces.
        """
        return {
            "ok": self.ok,
            "surfaces": dict(self.surfaces),
            "finding_count": len(self.findings),
            "findings": [dataclasses.asdict(f) for f in self.findings],
        }


def _check_signature_params(
    findings: list[SemVerFinding],
    *,
    symbol: str,
    callable_obj: Any,
    required_params: tuple[str, ...],
    require_var_kw: bool = True,
) -> None:
    try:
        sig = inspect.signature(callable_obj)
    except (TypeError, ValueError) as exc:
        findings.append(SemVerFinding(surface="signatures", symbol=symbol, message=f"Uninspectable signature: {exc}"))
        return
    params = sig.parameters
    findings.extend(
        SemVerFinding(surface="signatures", symbol=symbol, message=f"Missing required parameter {name!r} in {sig}")
        for name in required_params
        if name not in params
    )
    if require_var_kw and not any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        findings.append(SemVerFinding(surface="signatures", symbol=symbol, message=f"Signature {sig} dropped **kwargs"))


def _check_endpoint_verbs(findings: list[SemVerFinding], cls_name: str, cls_obj: Any) -> None:
    for verb, req_params in _ENDPOINT_VERB_SPECS:
        method = getattr(cls_obj, verb, None)
        if method is None:
            findings.append(
                SemVerFinding(surface="signatures", symbol=f"{cls_name}.{verb}", message=f"Missing {verb!r}")
            )
            continue
        _check_signature_params(findings, symbol=f"{cls_name}.{verb}", callable_obj=method, required_params=req_params)


def check_exports(pkg: Any | None = None, builders_mod: Any | None = None) -> list[SemVerFinding]:
    """Surface 1: Audit public ``__all__``, PEP 562 lazy exports, and builders.

    Returns:
        list[SemVerFinding]: Any detected export or lazy-loading regressions.
    """
    target_pkg = _mod("mailjet_rest") if pkg is None else pkg
    target_builders = _mod("mailjet_rest.builders") if builders_mod is None else builders_mod
    pkg_all = set(getattr(target_pkg, "__all__", ()))
    findings = [
        SemVerFinding(surface="exports", symbol=f"mailjet_rest.__all__.{n}", message=f"Removed {n!r} from __all__")
        for n in sorted(EXPECTED_PUBLIC_EXPORTS - pkg_all)
    ]
    for name in sorted(EXPECTED_PUBLIC_EXPORTS | {"__version__"} | EXPECTED_LAZY_SUBMODULES):
        try:
            getattr(target_pkg, name)
        except (AttributeError, ImportError) as exc:
            findings.append(
                SemVerFinding(surface="exports", symbol=f"mailjet_rest.{name}", message=f"Lazy load failed: {exc}")
            )
    findings.extend(
        SemVerFinding(surface="exports", symbol=f"mailjet_rest.builders.{n}", message=f"Missing builder {n!r}")
        for n in sorted(EXPECTED_BUILDER_EXPORTS)
        if not hasattr(target_builders, n)
    )
    return findings


def check_signatures(
    *,
    client_cls: Any | None = None,
    async_client_cls: Any | None = None,
    config_cls: Any | None = None,
    endpoint_cls: Any | None = None,
    async_endpoint_cls: Any | None = None,
    default_timeout: Any | None = None,
) -> list[SemVerFinding]:
    """Surface 2: Audit constructor, config, endpoint verb/__call__/stream signatures, and timeout.

    Returns:
        list[SemVerFinding]: Any detected signature or default-timeout regressions.
    """
    client_mod = _mod("mailjet_rest.client")
    endpoint_mod = _mod("mailjet_rest.endpoint")
    c_cls = client_mod.Client if client_cls is None else client_cls
    ac_cls = client_mod.AsyncClient if async_client_cls is None else async_client_cls
    cfg_cls = _mod("mailjet_rest.config").Config if config_cls is None else config_cls
    ep_cls = endpoint_mod.Endpoint if endpoint_cls is None else endpoint_cls
    aep_cls = endpoint_mod.AsyncEndpoint if async_endpoint_cls is None else async_endpoint_cls
    timeout = (
        getattr(_mod("mailjet_rest.types"), "_DEFAULT_TIMEOUT", None) if default_timeout is None else default_timeout
    )

    findings: list[SemVerFinding] = []
    if timeout != 60:
        findings.append(
            SemVerFinding(
                surface="signatures", symbol="mailjet_rest.types._DEFAULT_TIMEOUT", message=f"Got {timeout!r}"
            )
        )
    _check_signature_params(
        findings,
        symbol="Client.__init__",
        callable_obj=c_cls.__init__,
        required_params=("self", "auth", "config", "user_agent", "warn_unclosed", "ssl_context"),
    )
    _check_signature_params(
        findings,
        symbol="AsyncClient.__init__",
        callable_obj=ac_cls.__init__,
        required_params=("self", "auth", "config", "transport", "user_agent", "warn_unclosed", "ssl_context"),
    )
    _check_signature_params(
        findings, symbol="Config", callable_obj=cfg_cls, required_params=_CONFIG_PARAMS, require_var_kw=False
    )
    _check_endpoint_verbs(findings, "Endpoint", ep_cls)
    _check_endpoint_verbs(findings, "AsyncEndpoint", aep_cls)
    return findings


def check_slots(classes: Mapping[str, type[Any]] | None = None) -> list[SemVerFinding]:
    """Surface 3: Verify ``__slots__`` presence across core SDK and mock classes.

    Returns:
        list[SemVerFinding]: Any classes missing ``__slots__`` in ``__dict__``.
    """
    if classes is None:
        cm, em, tm = _mod("mailjet_rest.client"), _mod("mailjet_rest.endpoint"), _mod("mailjet_rest.testing")
        resolved: Mapping[str, type[Any]] = {
            "BaseClient": cm.BaseClient,
            "Client": cm.Client,
            "AsyncClient": cm.AsyncClient,
            "BaseEndpoint": em.BaseEndpoint,
            "Endpoint": em.Endpoint,
            "AsyncEndpoint": em.AsyncEndpoint,
            "Config": _mod("mailjet_rest.config").Config,
            "MockMailjetClient": tm.MockMailjetClient,
            "MockEndpoint": tm.MockEndpoint,
            "MockResponse": tm.MockResponse,
        }
    else:
        resolved = classes
    findings: list[SemVerFinding] = []
    for name in EXPECTED_SLOTTED_CLASS_NAMES:
        cls_obj = resolved.get(name)
        if cls_obj is None:
            findings.append(SemVerFinding(surface="slots", symbol=name, message=f"Missing slotted class {name!r}"))
        elif "__slots__" not in cls_obj.__dict__:
            findings.append(SemVerFinding(surface="slots", symbol=name, message=f"Class {name!r} lacks __slots__"))
    return findings


def _check_single_exc(
    findings: list[SemVerFinding],
    mod: Any,
    mod_name: str,
    exc_name: str,
    parent_names: tuple[str, ...],
    errors_mod: Any,
) -> None:
    exc_cls = getattr(mod, exc_name, None)
    if not isinstance(exc_cls, type):
        findings.append(
            SemVerFinding(surface="exceptions", symbol=f"{mod_name}.{exc_name}", message=f"Missing {exc_name!r}")
        )
        return
    for parent_name in parent_names:
        parent_cls = Exception if parent_name == "Exception" else getattr(errors_mod, parent_name, None)
        if not isinstance(parent_cls, type) or not issubclass(exc_cls, parent_cls):
            findings.append(
                SemVerFinding(
                    surface="exceptions", symbol=f"{mod_name}.{exc_name}", message=f"Not a subclass of {parent_name!r}"
                )
            )


def check_exception_mro(errors_mod: Any | None = None, webhooks_mod: Any | None = None) -> list[SemVerFinding]:
    """Surface 4: Verify exception MRO hierarchy rooted at ``ApiError`` including ``WebhookVerificationError``.

    Returns:
        list[SemVerFinding]: Any missing exception classes or broken inheritance edges.
    """
    target_errors = _mod("mailjet_rest.errors") if errors_mod is None else errors_mod
    target_webhooks = _mod("mailjet_rest.webhooks") if webhooks_mod is None else webhooks_mod
    findings: list[SemVerFinding] = []
    for exc_name, parent_names in _EXCEPTION_PARENTS.items():
        _check_single_exc(findings, target_errors, "mailjet_rest.errors", exc_name, parent_names, target_errors)
    _check_single_exc(
        findings, target_webhooks, "mailjet_rest.webhooks", "WebhookVerificationError", ("ApiError",), target_errors
    )
    return findings


def check_typing_stubs(package_dir: Path | None = None) -> list[SemVerFinding]:
    """Surface 5: Verify PEP 561 ``py.typed`` marker and ``.pyi`` stub files exist.

    Returns:
        list[SemVerFinding]: Any missing typing marker or stub files.
    """
    if package_dir is not None:
        pkg_dir = package_dir
    else:
        repo_pkg = REPO_ROOT / "mailjet_rest"
        if repo_pkg.is_dir():
            pkg_dir = repo_pkg
        else:
            spec = importlib.util.find_spec("mailjet_rest")
            pkg_dir = Path(spec.origin).resolve().parent if spec is not None and spec.origin is not None else repo_pkg
    return [
        SemVerFinding(surface="typing_stubs", symbol=f"mailjet_rest/{f}", message=f"Missing {pkg_dir / f}")
        for f in EXPECTED_STUB_FILES
        if not (pkg_dir / f).is_file()
    ]


def check_route_map(
    route_map: Mapping[str, Any] | None = None, deprecation_advisory: Mapping[str, str] | None = None
) -> list[SemVerFinding]:
    """Surface 6: Verify ``ROUTE_MAP`` non-regression and deprecation advisory parity.

    Returns:
        list[SemVerFinding]: Any missing canonical routes or advisory mismatches.
    """
    routes_mod = _mod("mailjet_rest.routes")
    resolved_routes = routes_mod.ROUTE_MAP if route_map is None else route_map
    resolved_advisory = routes_mod.DEPRECATION_ADVISORY if deprecation_advisory is None else deprecation_advisory
    findings: list[SemVerFinding] = []
    if len(resolved_routes) < len(EXPECTED_V1110_ROUTES):
        findings.append(
            SemVerFinding(
                surface="routes", symbol="mailjet_rest.routes.ROUTE_MAP", message=f"Shrunk to {len(resolved_routes)}"
            )
        )
    findings.extend(
        SemVerFinding(surface="routes", symbol=f"mailjet_rest.routes.ROUTE_MAP[{r!r}]", message=f"Missing route {r!r}")
        for r in sorted(EXPECTED_V1110_ROUTES - set(resolved_routes.keys()))
    )
    if resolved_advisory.get("webhook") != "eventcallbackurl":
        findings.append(
            SemVerFinding(surface="routes", symbol='DEPRECATION_ADVISORY["webhook"]', message="Advisory drift")
        )
    return findings


def run_all_checks() -> SemVerReport:
    """Run all six 1.x SemVer compatibility checks and return a structured report.

    Returns:
        SemVerReport: Aggregated pass/fail status and findings across all six surfaces.
    """
    surface_results = {
        "exports": check_exports(),
        "signatures": check_signatures(),
        "slots": check_slots(),
        "exceptions": check_exception_mro(),
        "typing_stubs": check_typing_stubs(),
        "routes": check_route_map(),
    }
    all_findings = [f for group in surface_results.values() for f in group]
    return SemVerReport(
        ok=not all_findings, surfaces={k: not v for k, v in surface_results.items()}, findings=all_findings
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the 1.x SemVer compatibility gate.

    Returns:
        int: Process exit code (``0`` on pass, ``1`` on violation when ``--check`` is set).
    """
    parser = argparse.ArgumentParser(description="Audit mailjet_rest 1.x SemVer non-breaking surfaces.")
    parser.add_argument("--check", action="store_true", help="Exit non-zero on any SemVer surface violation.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON report to stdout.")
    args = parser.parse_args(argv)
    if not args.check and not args.json:
        parser.error("Specify --check and/or --json.")

    report = run_all_checks()
    if args.json:
        sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
    elif report.ok:
        sys.stdout.write("SemVer 1.x surface gate: PASS (6/6 surfaces verified)\n")
    else:
        for finding in report.findings:
            sys.stderr.write(f"FAIL [{finding.surface}] {finding.symbol}: {finding.message}\n")
    return (0 if report.ok else 1) if args.check else 0


if __name__ == "__main__":
    sys.exit(main())
