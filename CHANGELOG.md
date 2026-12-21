# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

______________________________________________________________________

## [Unreleased]

## [1.12.0] - 2026-12-21

### Added

- **1.x SemVer Surface Gate (`scripts/check_semver_surface.py`):** Added an automated 1.x SemVer compatibility gate (`--check`, `--json`) validating public exports, call signatures, `__slots__` (including `Endpoint.__call__`, `Endpoint.stream`, and `WebhookVerificationError`), exception MRO, `.pyi` stubs, and `ROUTE_MAP` parity.
- **OpenVEX v0.2.0 Advisory & SBOM Validation (`security/mailjet-rest.openvex.json`, `scripts/stamp_sbom.py`):** Folded OpenVEX v0.2.0 exploitability attestation into `scripts/stamp_sbom.py` via `--vex <path>` (cross-checking CycloneDX 1.5 release SBOMs) and standalone `--check-vex <path>` (validating `pyproject.toml` `speedups = []` and `mailjet_rest._json.MIN_SAFE_ORJSON_VERSION >= (3, 13, 1)` quarantine parity, strict PEP 440 pre-release rejection, and rejecting `affected`/`under_investigation` statuses).
- **Expanded Free-Threaded `3.14t` CI Coverage:** Expanded free-threaded CPython `3.14t` CI coverage across `[async,tests]`, `slotscheck`, and contract test gates.

### Changed

- **Subtractive Consolidation (`#207`, `#208`):** Deduplicated TLS/redirect validation and endpoint stream pagination across `mailjet_rest.client` and `mailjet_rest.endpoint`, unified retry/version/PEP 562 helpers in `mailjet_rest.utils`, hardened TLS context configuration, and pruned dead shims.
- **Supported Security Floor (`SECURITY.md`):** Updated `SECURITY.md` Supported Versions to `1.12.x` (`< 1.12.0` unsupported).
- **Conda `orjson` Constraint (`conda.recipe/meta.yaml`):** Raised `run_constrained` `orjson >=3.10.0` to `orjson >=3.13.1` and staged CI workflow, `SECURITY.md`, and `security/mailjet-rest.openvex.json` files in `test.source_files`.

### Fixed

- **Free-Threaded CPython `3.14t` Lock-Outside-Import & PEP 562 Synchronization:** Hardened `mailjet_rest._httpx_compat` (`_resolve_httpx2()` executing `importlib.import_module("httpx2")` outside `_httpx2_lock` with atomic CAS append under `RLock`) and synchronized PEP 562 lazy module attribute binding (import outside lock, bind under `RLock`) across `mailjet_rest.__init__`, `mailjet_rest.client`, `mailjet_rest.endpoint`, `mailjet_rest.utils.__init__`, `mailjet_rest.utils.guardrails`, and `mailjet_rest.utils.html_guard`.
- **`AsyncClient` Close Guard & Fail-Closed `ssl_context` + `cert` Check:** Added a `self._closed` `RuntimeError` guard at `AsyncClient._execute_request` entry (matching `Client._execute_request` and preventing `isolated=True` requests after `await client.aclose()`), and updated `build_httpx2_transport` in `mailjet_rest.utils.transport_security` to raise `ValueError` when `ssl_context` is combined with `cert` (while falling back to `get_secure_ssl_context(ca_bundle)` when a per-call `ca_bundle` is passed without `cert`).
- **Push-Only Draft Release Staging (`.github/workflows/publish.yml`):** Guarded `stage-github-release` with `github.event_name == 'push' &&` so draft SBOM staging runs only on `v*` tag pushes.
- **Isolated `conda-build` Script Fallbacks (`scripts/check_semver_surface.py`, `scripts/stamp_sbom.py`):** Added installed-package `importlib.util.find_spec` fallbacks when `REPO_ROOT / "mailjet_rest"` is absent during isolated `conda-build` test execution.
- **CodeQL `#113` Unused Import & Hygiene Ratchet (`mailjet_rest/client.py`, `scripts/check_codeql_hygiene.py`):** Removed the top-level `_httpx2_cache` import in `mailjet_rest/client.py` in favor of lazy resolution in `__getattr__()`, and tightened `scripts/check_codeql_hygiene.py` to flag unused `_`-prefixed imports in non-test files.
- **Mutation & Fuzzing Hygiene (`pyproject.toml`, `tests/fuzz/fuzzer.dict`, `scripts/harvest_fuzzer_dict.py`):** Deselected `test_pep562_lazy_submodules_resolve_without_eager_cold_boot` in `[tool.mutmut].pytest_add_cli_args` (where `mutmut`'s instrumentation wrapper loads `dataclasses` on mutated `mailjet_rest/utils/version.py`), and enriched `tests/fuzz/fuzzer.dict` (`3,945 -> 4,005` entries) from ClusterFuzzLite CI logs and local Atheris runs with `_TYPO_EXACT_HEX_TOKENS` hex-shielding.

### Security

- **Hardened `manage.sh` Audit Venv Cleanup (`CWE-59`):** Guarded `audit_venv` removal in `manage.sh` with `[ -n "${audit_venv:-}" ] && rm -rf -- "${audit_venv:?}"`.
- **Ongoing `orjson <= 3.13.0` & Pre-Release Quarantine (`CERT VU#691395` / `PYSEC-2026-4403..4406`):** Updated `mailjet_rest._json._is_safe_orjson()` to reject PEP 440 pre-release/dev suffixes (`3.13.1rc1`, `3.13.1a1`, `3.13.1b1`, `3.13.1dev0`, `3.13.1.dev0`, `3.14.0rc1`) alongside `orjson <= 3.13.0`; `speedups = []` remains enforced and attested via `security/mailjet-rest.openvex.json` and `scripts/stamp_sbom.py --check-vex` / `--vex`.

### Migration Notes (Upgrading from `v1.11.x`)

- **Zero Breaking Changes:** Drop-in `1.x` minor release verified by `scripts/check_semver_surface.py --check` (all 6 surfaces: exports, signatures, `__slots__`, exception MRO, `.pyi` stubs, and `ROUTE_MAP`).
- **Security Floor & Runtime Quarantine:** Security fixes target `1.12.x` (`< 1.12.0` unsupported in `SECURITY.md`). `mailjet_rest._json` rejects `orjson <= 3.13.0` and pre-release builds, and `conda.recipe/meta.yaml` constrains `orjson >=3.13.1`.

### Pull Requests Merged

- PR #216: Release 1.12.0.
- PR #211: docs(v1.12.0): document 3.14t lock-outside-import, AsyncClient guard, and SemVer/OpenVEX gates (6/6).
- PR #210: ci(gates): add 1.x semver surface gate.
- PR #209: ci(gates): fold OpenVEX v0.2.0 into stamp_sbom, harden manage.sh, and update CI.
- PR #208: refactor(utils): unify retry/version/PEP 562 helpers, harden TLS context, and prune dead shims.
- PR #207: refactor(client): deduplicate TLS/redirect checks and endpoint stream pagination.
- PR #206: fix(concurrency): harden 3.14t lock-outside-import and AsyncClient close guard.

## [1.11.1] - 2026-12-20

### Fixed

- **Python 3.15 + OpenSSL `< 3.5` Compatibility (`SSLContext.get_groups()` `NotImplementedError`, Fixes #212):** On Python 3.15 builds linked against OpenSSL older than 3.5 (for example, Ubuntu 24.04 LTS / Heroku-24 shipping `OpenSSL 3.0.13`, or OpenSSL 3.1–3.4), `ssl.SSLContext.get_groups()` exists as a callable method but raises `NotImplementedError` ([What's New in Python 3.15 — ssl](https://docs.python.org/3/whatsnew/3.15.html#ssl)). Hardened `_configure_tls_groups()` in `mailjet_rest/utils/transport_security.py` so recoverable backend capability exceptions across `get_groups()` and `set_groups()` fall through to `set_groups()` and, if rejected there, leave the TLS library's default key-exchange groups intact without interrupting sync or async requests.

### Security

- **Fail-Closed TLS Fallback Preserved:** When `_configure_tls_groups()` falls back to the TLS backend's default groups on OpenSSL `< 3.5`, `mailjet-rest` still enforces `ssl.TLSVersion.TLSv1_2` minimum (`CWE-326`), `ssl.CERT_REQUIRED`, `check_hostname = True` (`CWE-295`), and `OP_NO_COMPRESSION`.
- **OpenSSL Runtime Lifecycle Advisory:** `OpenSSL 3.0.13` was originally released upstream on 30 January 2024 ([OpenSSL 3.0 Series Release Notes](https://openssl-library.org/news/openssl-3.0-notes/)), and the upstream **OpenSSL 3.0 LTS** branch reached End-of-Life on **7 September 2026** ([OpenSSL Release Strategy](https://openssl-library.org/roadmap/)). While `v1.11.1` restores full compatibility with distro-maintained OpenSSL `< 3.5` builds (such as Ubuntu 24.04 LTS security backports), linking Python 3.15 against **OpenSSL 3.5+ LTS** is recommended for active upstream OpenSSL support, `SSLContext.get_groups()` introspection, and hybrid post-quantum key exchange (`SecP384r1MLKEM1024`, `X25519MLKEM768`).

### Migration Notes (Upgrading from `v1.11.0` or `v1.10.x`)

- **Drop-In Patch Release:** Zero breaking API, signature, or typing changes. Deployments that pinned `mailjet-rest==1.10.0` due to #212 on Python 3.15 + OpenSSL `< 3.5` can upgrade directly to `v1.11.1`.

### Pull Requests Merged

- PR #214: Release 1.11.1 (Fixes #212).

## [1.11.0] - 2026-12-16

### Added

- **Custom `user_agent` & `ssl_context` Injection:** Added CRLF-validated `user_agent` prefix support (prepending to `mailjet-apiv3-python/v<version>`) and custom stdlib `ssl.SSLContext` injection across `Config`, `Client`, and `AsyncClient`.
- **Centralized JSON & Async Compatibility Helpers (`mailjet_rest._json`, `mailjet_rest._httpx_compat`):** Added `mailjet_rest._json` (`HAS_ORJSON`, `MIN_SAFE_ORJSON_VERSION = (3, 13, 1)`) with `orjson >= 3.13.1` fast-path gating (`CERT VU#691395` quarantine for `orjson <= 3.13.0`) and transparent standard library `json` fallback, plus `mailjet_rest._httpx_compat` (`HAS_HTTPX2`, `get_httpx2()`, `require_httpx2()`) for optional `httpx2 >= 2.7.0` (`[async]`) runtime capability checks.
- **Webhook Payload & Batch Helpers (`mailjet_rest.webhooks`):** Added `verify_webhook_payload()`, `parse_webhook_event()`, and `parse_webhook_batch()` (lazily exported from `mailjet_rest` alongside `WebhookEvent.from_dict()`), plus enhanced `MockMailjetClient` with FIFO response queues, per-route overrides, `calls_for()` / `last_request` inspection, and sync/async `.stream()` support.
- **CI Hygiene, Coverage & Mutation Gates:** Added `scripts/check_per_file_coverage.py`, `scripts/check_codeql_hygiene.py`, `scripts/run_mutmut_gate.py` (supporting `mutmut` v2/v3 with `--clean` and `--json`), `scripts/run_fuzz_campaign.sh`, `.pre-commit-config.yaml` local `check-openapi-parity` / `check-codeql-hygiene` hooks, `manage.sh` targets (`harvest_dict`, `mutation_gate`, `fuzz_campaign`, `FUZZ_FILTER`), expanded `[tool.mutmut] only_mutate` to 17 core modules, and a free-threaded Python `3.14t` CI job in `.github/workflows/commit_checks.yaml`.
- **OpenAPI 3.1 Parity, Migration Docs & Offline Samples:** Added `scripts/verify_openapi_parity.py`, `MIGRATION.md`, offline-safe `samples/` fallbacks, and 114-path / 177-operation OpenAPI 3.1 parity verification across unit, integration contract, Hypothesis property, and Atheris fuzz test tiers.

### Changed

- **Python 3.11+ Minimum Requirement (`requires-python = ">=3.11"`):** Dropped Python 3.10 support as scheduled in `v1.10.0` (the sole compatibility floor change in `v1.11.0`, with zero breaking runtime API changes), updated PyPI classifiers (`3.11`–`3.15`, `Development Status :: 5 - Production/Stable`), and updated `ruff` (`>=0.17.7`) and `mypy` targets to `py311`.
- **Optional Extras & Conda Constraints (`[async]`, `[speedups]`):** Bumped `[async]` minimum to `httpx2>=2.7.0`, temporarily emptied `[speedups]` pending an upstream `orjson` fix for `CERT VU#691395`, and constrained `httpx2 >=2.7.0` and `orjson >=3.10.0` in `conda.recipe/meta.yaml` `run_constrained`.
- **Opt-In Unclosed-Client Leak Guard (`warn_unclosed=False` default):** Preserved `warn_unclosed=False` as the default for full `v1.10.0` backward compatibility while backing `warn_unclosed=True` with a cycle-free `weakref.finalize` `ResourceWarning` guard.
- **Config Secret Redaction (`Config.__repr__`):** Masked sensitive proxy/credential fields in `Config.__repr__()`.
- **Stream-Rewind Retry Safety:** `Endpoint` and `AsyncEndpoint` now snapshot seekable file-like stream offsets before the first attempt and rewind before retries, skipping retries for unseekable streams.

### Fixed

- **ClusterFuzzLite SARIF Category Alignment (CI Job 151982932309):** Aligned ClusterFuzzLite batch and PR SARIF upload categories (`cflite-${{ matrix.sanitizer }}`) to resolve GitHub Code Scanning configuration mismatch warnings.
- **Fuzzer Dictionary Enrichment:** Harvested candidate tokens from 180-day ClusterFuzzLite CI logs into `tests/fuzz/fuzzer.dict` (`3,826` -> `3,945` entries).

### Security

- **Unpatched `orjson <= 3.13.0` Quarantine (`CERT VU#691395` / `PYSEC-2026-4403..4406`):** Quarantined `orjson < 3.13.1` at import time in `mailjet_rest._json` (`MIN_SAFE_ORJSON_VERSION = (3, 13, 1)`, falling back to stdlib `json`) and temporarily emptied `mailjet-rest[speedups]`, `environment-dev.yaml`, and `.pre-commit-config.yaml` `pip-audit` dependencies until an upstream patched `orjson` release is published.
- **CNSA 2.0 / Post-Quantum TLS Group Prioritization:** Updated `SecurityGuard.create_tls_context()` to prioritize ML-KEM hybrid and P-384+ key-exchange groups when supported by OpenSSL, with `MAILJET_TLS_STRICT_PQC=1` / `allow_256bit_ecc=False` strict mode.
- **Immutable GitHub Release SBOM Staging:** Added `stage-github-release` draft SBOM staging on `v*` tag pushes in `.github/workflows/publish.yml` and made `publish` promote drafts while gracefully skipping SBOM uploads on immutable or already-attached releases.

### Migration Notes (Upgrading from `v1.10.x`)

- **Python `>= 3.11` Minimum Requirement:** Dropped EOL Python 3.10 support (`requires-python = ">=3.11"`). `v1.11.0` introduces zero breaking runtime API changes; all synchronous `Client`, `AsyncClient`, builders, and `mailjet_rest.webhooks` / `mailjet_rest.utils.guardrails` imports remain backward-compatible.
- **Optional Extras (`[async]`, `[speedups]` Quarantine):** `mailjet-rest[async]` now requires `httpx2 >= 2.7.0`. `mailjet-rest[speedups]` is temporarily empty pending an upstream `orjson` fix for `CERT VU#691395` (`PYSEC-2026-4403..4406`), with `mailjet_rest._json` quarantining `orjson < 3.13.1` to stdlib `json`.
- **Lifecycle, `user_agent`, `ssl_context` & Stream-Rewind Safety:** `warn_unclosed` remains `False` by default (backed by a cycle-free `weakref.finalize` guard when `True`), `user_agent` prepends a CRLF-validated prefix, `ssl_context` accepts a validated stdlib `ssl.SSLContext`, and `Endpoint`/`AsyncEndpoint` rewind seekable streams before retries while skipping retries on unseekable streams.
- **Webhook Helpers & `MockMailjetClient`:** Added `verify_webhook_payload()`, `parse_webhook_event()`, and `parse_webhook_batch()`, plus `queue_response()`, `set_route_response()`, `calls_for()`, `last_request`, and sync/async `.stream()` on `MockMailjetClient`.

### Pull Requests Merged

- PR #205: build(deps): bump oss-fuzz-base/base-builder-python in /.clusterfuzzlite
- PR #204: build(deps): bump the codeql-action group with 3 updates
- PR #203: Release 1.11.0.
- PR #202: docs(text): add Diataxis reference tables and polish v1.11.0 documentation prose (11/11).
- PR #201: ci(hardening): fix draft release lookup, extract stamp_sbom.py, harden scripts, and add \_json/webhook fuzzers (10/11).
- PR #200: fix(dx): harden webhook signed_timestamp & PII repr, MockMailjetClient parity, and RFC 2606 samples (9/11).
- PR #199: fix(transport): gate adapter retries via ContextVar, enforce stream/closed safety, and decouple .pyi stubs (8/11).
- PR #198: fix(security): isolate per-call mTLS contexts, enforce TLS 1.2+ bounds, and harden RedactingFilter (7/11).
- PR #196: docs(v1.11.0): add OpenAPI 114-path parity, release docs & CERT VU#691395 orjson quarantine (6/11).
- PR #195: docs(samples): modernize all 16 sample scripts with typing and offline recipes (5/6).
- PR #194: feat(dx): expand MockMailjetClient queuing/streaming and webhook payload helpers (4/6).
- PR #193: feat(transport): add user_agent, weakref finalizers, PQC TLS, and stream-rewind retries (3/6).
- PR #192: test(hygiene): add Client context-manager cleanup and optional httpx2 guards (2/6).
- PR #191: ci(v1.11.0): add Python 3.11+ CI gates, quality scripts, and compat shims (1/6).
- PR #189: build(deps): bump oss-fuzz-base/base-builder-python from `5a20f69` to `135280f` in /.clusterfuzzlite.
- PR #188: build(deps): bump ossf/scorecard-action from 2.5.0 to 2.6.0.
- PR #186: build(deps): bump the codeql-action group with 3 updates.
- PR #185: build(deps): bump oss-fuzz-base/base-builder-python from `21f6fab` to `5a20f69` in /.clusterfuzzlite.

## [1.10.0] - 2026-11-23

### Added

- **Asynchronous Client (`mailjet-rest[async]`):** Added `AsyncClient` and `AsyncEndpoint` backed by `httpx2>=2.0.0` (with HTTP/2 support, connection pool self-healing on `.is_closed`, isolated ephemeral mTLS/proxy clients, and non-blocking `asyncio.sleep` full-jitter retries).
- **PEP 562 Lazy Top-Level Exports:** Added lazy exports in `mailjet_rest/__init__.py` for `Client`, `AsyncClient`, `Endpoint`, `AsyncEndpoint`, `Config`, `get_version`, `__version__`, and all exception classes so synchronous callers pay zero `httpx2`/`asyncio` import cost.
- **Health Probe & DX Helpers:** Added `client.ping()` / `await client.ping()`, `client.available_endpoints`, and `difflib` `"Did you mean '...'?"` attribute typo hints.
- **OpenAPI Route Parity & Consolidated Types:** Added 7 routes to `ROUTE_MAP` (`89` total: `send_v31`, `v4` `contacts`, `v1_templates`, `template_contents_lock`, `template_contents_publish`, `template_contents_unlock`, `data_images_by_type`) and consolidated `18` type aliases + `17` OpenAPI `TypedDict` DTOs in `mailjet_rest/types.py`.
- **PEP 484 Stubs & AST Sync:** Added deterministic `mailjet_rest/client.pyi` and `mailjet_rest/endpoint.pyi` stubs verified by `scripts/check_stubs.py --check`.
- **Stateful Property Testing, Coverage/Mutation Gates & Async/Webhook Fuzzing:** Added `MessageBuilderMachine`, `AsyncClientStateMachine`, loopback TLS 1.3 integration tests (`tests/integration/test_local_https_integration.py`), deep branch/mutation suites (`tests/unit/test_edge_cases_deep.py`, `tests/unit/test_testing_and_webhooks.py`, `tests/unit/test_mutation_kills.py`) reaching `99.38%` branch coverage (`>= 93%` gate), `mutmut` v3 gate (`[mutation]` extra + `manage.sh mutation`; `87.3%` killed on 10-module baseline, expanded `only_mutate` to 15 core/security modules), `36` Atheris fuzz targets (including `3` async fuzzers + `fuzz_webhooks.py`), `scripts/harvest_fuzzer_dict.py`, and enriched `tests/fuzz/fuzzer.dict` (`3,333` entries).
- **Documentation & Samples:** Added `samples/async_client_sample.py`, `samples/messages_sample.py`, `samples/batch_sample.py`, `samples/account_settings_sample.py`, `Async Quick Start` and updated `Type Hinting` in `README.md`, refreshed `README.md` status badges and interactive section-jump capability buttons, added `AsyncClient` smoke coverage in `samples/smoke_readme_runner.py`, expanded `samples/content_api_sample.py`, `samples/contacts_sample.py`, `samples/webhooks_sample.py`, `samples/statistic_sample.py`, and `samples/sender_and_domain_samples.py`, and ensured all sample scripts include runtime credential guards in `__main__`.
- **Moved Seed Harvester to `scripts/`:** Relocated `tests/fuzz/seed_harvester.py` to `scripts/seed_harvester.py` and expanded its targets/seeds for `v4` GDPR `contacts`, `v1` Content API routes, and RFC 8058 headers.
- **Release SBOM Artifacts & Distribution Hygiene:** Added automated CycloneDX 1.5 JSON SBOM generation (`cyclonedx-py` with dynamic package `version` and `purl` stamping), CI artifact upload, checkout-free GitHub Release asset attachment (`--repo "$GH_REPO"`) in `.github/workflows/publish.yml`, `environment-fuzz.yaml` sdist exclusion in `MANIFEST.in`, and CI/fuzzer dotfile `export-ignore` rules in `.gitattributes`.
- **Builder Deliverability, Tracking & Config Controls:** Added RFC 8058 `MessageBuilder.set_list_unsubscribe()`, `set_tracking()`, Gmail `102 KB` clip and missing inline `ContentID` warnings, opt-in `Config.warn_unclosed` (`ResourceWarning`), `Config.max_retries` (`<= 20`), and optional `mailjet-rest[speedups]` (`orjson>=3.10.0`) canonical JSON fingerprinting.
- **Ecosystem DX Modules:** Added slotted `MockMailjetClient` (`mailjet_rest.testing`) for zero-network unit tests and timing-safe `verify_webhook_signature` (`mailjet_rest.webhooks`) with replay-window enforcement, lazily exported at top level via PEP 562.
- **Python 3.15 & Native ARM64 CI Support:** Added official support for Python 3.15 across PyPI classifiers, CI test matrix (via isolated `mailjet` Conda runtime environment), `environment.yaml`, and documentation, plus dedicated native `ARM64` / `aarch64` CI verification (`windows-11-arm` `win-arm64` and `ubuntu-24.04-arm` `linux-arm64` with explicit anti-Prism `platform.machine()` guard).

### Changed

- **Modular Package Scaffolding:** Extracted cohesive internal modules (`mailjet_rest/errors.py`, `mailjet_rest/utils/retry.py`, `telemetry.py`, `routing.py`, `html_guard.py`, `filesystem_security.py`, `transport_security.py`) while preserving 100% `v1.9.1` facade compatibility (`BaseClient`, `BaseEndpoint`, `SecurityGuard`).
- **Slotted Memory Layout & Cold-Boot Optimization:** Applied `__slots__` across `BaseClient`, `Client`, `AsyncClient`, `BaseEndpoint`, `Endpoint`, `AsyncEndpoint`, `Config`, `MockMailjetClient`, `MockEndpoint`, `MockResponse`, and builders (`20` modules, `53` classes, `33` slotted verified via `slotscheck`), plus lazy `asyncio` and `HTMLParser` loading, O(1) pre-lock `_endpoint_cache` routing lookup, and O(1) UTF-8 char-length bounds in `MessageBuilder`.
- **PEP 440 Semver Parsing & CI Speedup:** Replaced naive dot-splitting with `parse_semver_triplet()` in `mailjet_rest/utils/version.py`; marked 3 heavy Hypothesis tests `@pytest.mark.property_heavy` and excluded them in `.github/workflows/commit_checks.yaml` (`-m "not property_heavy"`), while adding offline local HTTPS integration, `[speedups]`, sync-only (without `httpx2`), and native ARM64 (`windows-11-arm` and `ubuntu-24.04-arm`) CI verification legs.

### Fixed

- **Async Non-JSON Mapping Payloads:** Fixed `AsyncClient._execute_request` passing `dict`/`Mapping` payloads to `content=` (raising `TypeError` in `httpx2`) when `files=None` and `Content-Type` is non-JSON; now dispatches to `data=`.
- **Case-Insensitive `Content-Type` Override:** Fixed `build_endpoint_headers()` retaining duplicate `"Content-Type": "application/json"` when callers pass lowercase `"content-type"`.
- **Closure Reference-Cycle Leak:** Hoisted recursive `_deep_strip` out of `SecurityGuard.generate_payload_fingerprint()` into module-level `_deep_strip_volatile()` to eliminate per-call CPython closure cycles.
- **Builder & Credential Validation:** Enforced strictly positive non-boolean `int` `template_id` and `bool` `language_active` in `MessageBuilder.set_template()`, and wrapped non-Latin-1 `SecretAuth` encoding errors in explicit `ValueError`.
- **Code Scanning Alerts:** Resolved cyclic `client`/`endpoint` `TYPE_CHECKING` imports, unused imports/variables, empty `except` blocks, and mixed module import styles across tests/samples/fuzzers.
- **Live Endpoint Headers, HTTP 304 & Sample Fixes:** Updated `build_endpoint_headers()` to send `Content-Type: text/csv` on `*_csverror` endpoints (`batchjob_csverror`), excluded HTTP `304 Not Modified` from `BaseClient._check_unexpected_redirect` warnings/audits, added `messagesentstatistics -> statcounters` to `DEPRECATION_ADVISORY`, and fixed live sample errors across `async_client_sample.py`, `batch_sample.py`, `contacts_sample.py`, `messages_sample.py`, `new_sample.py`, and `sender_and_domain_samples.py`.
- **Stream Uploads, Closed Async Sessions & Sync Retry Exception Fidelity:** Fixed `AsyncClient._execute_request` to read seekable synchronous streams (`io.BytesIO`, `io.StringIO`) cleanly per retry attempt without raising `httpx2` sync-stream `RuntimeError`, fixed `AsyncClient.session` to mark stripped post-`aclose()` placeholder clients with `ClientState.CLOSED` (`is_closed is True`), and set `JitterRetry(raise_on_status=False)` in `DEFAULT_RETRY_STRATEGY` and `Client._build_session()` so exhausted `429`/`5xx` retries raise typed `ApiRateLimitError`/`MailjetApiError` with `status_code` and `response_body` instead of `requests.RetryError`.
- **Conda Build & Environment Config:** Fixed isolated `conda-build` unit-test imports, `pyproject.toml` `test.source_files` staging, pre-tag `_version.py` / `SETUPTOOLS_SCM_PRETEND_VERSION` version resolution (`GIT_DESCRIBE_NUMBER == '0'`), and installed-package stub/route path resolution (`conda.recipe/meta.yaml`, `scripts/check_stubs.py`, `scripts/harvest_fuzzer_dict.py`), resolved nested `envs/*/bin/conda` discovery in `manage.sh fuzz_all`, constrained `httpx2>=2.0.0` as optional (`run_constrained`) in `conda.recipe/meta.yaml`, removed broken `conda-build` selectors from `environment*.yaml`, and removed `conda-forge` from `environment-dev.yaml` (moving `pyright` to `pip` and bounding dev Python to `<3.15` until `conda` in `defaults` supports `py315`).
- **Hardening (`Client`, `AsyncClient`, `webhooks`, `MockMailjetClient`, `TimeoutError`, `samples/`, & CI):** Fixed case-insensitive `Content-Type` (`+json`) JSON body serialization in `BaseClient._normalize_request_parts`, enforced fail-closed non-empty `webhook_secret` validation and signed-timestamp guidance in `verify_webhook_signature`, defaulted `Config.trust_env=False` with case-insensitive `AsyncClient` proxy-mapping resolution, scoped `Idempotency-Key` fingerprints by `(method, url)` preserving `SandboxMode`, cached stream reads before `AsyncClient` retries and preserved initial seek offsets in `reset_stream_pointers`, added dual `builtins.TimeoutError` inheritance, dual sync/async `MockResponse` awaitability, and valid JSON payloads on `dry_run=True`, refactored `samples/*.py` for lazy credential initialization (and removed `MAX_HOOK_OUTPUT_CHARS` and `bearer_token[:10]` logging), isolated `security.yml` `pip-audit` against `.audit-venv`, and hardened `publish.yml`, `.clusterfuzzlite/build.sh`, `cflite_batch.yml`, and `manage.sh`.
- **`v1.9.1` Backward-Compatibility Shims (`#BC-1`..`#BC-3`) & CI Fixes:** Restored lazy PEP 562 submodule attribute resolution (`import mailjet_rest; mailjet_rest.<submod>` and `mailjet_rest.utils.<submod>`) with zero cold-boot import overhead; updated `Client.__getattr__` and `AsyncClient.__getattr__` to honor `unittest.mock.patch("mailjet_rest.client.Endpoint")` and `AsyncEndpoint`; routed HTTP error mapping through `self._handle_api_error()` and preserved subclass/mock overrides on `_extract_telemetry` and `_log_request` via $O(1)$ class-identity fast-skip (`BaseClient._record_success_telemetry()`); restored `BaseEndpoint._check_deprecation()` and legacy module `__getattr__` shims (`client.py`, `endpoint.py`, `utils/guardrails.py`) locked by `tests/regression/clients_and_endpoints/test_v191_contract_compatibility.py`; escaped Windows `C:\Users\...` backslashes in `test_html_and_fs_mutation_contracts.py` (`re.escape`), and separated `parseroute.delete()` teardown from `assert` in `test_endpoints_matrix_async.py` / `test_endpoints_matrix_sync.py` (`CodeQL py/asserts-side-effect`).

### Security

- **Per-Call SSRF, HTTPS-Only Remote Endpoints (`CWE-319`), Header, Token, Proxy & Multipart Hardening:** Added per-call `validate_target_url()` (with $O(1)$ `scheme://authority/` prefix fast-path), restricted unencrypted `http://` strictly to local loopback hosts (`localhost`, `127.0.0.1`, `::1`) while enforcing `https://` on `mailjet.com` and `*.mailjet.com` (`CWE-319`), added NUL/C1/BiDi filtering across headers/Bearer tokens/proxies/multipart uploads, cached TLS 1.2+ `SSLContext` + `build_ssl_context_with_cert()`, bounded retries (`MAX_RETRIES_LIMIT = 20`) & `60.0s` RFC 9110 `Retry-After` cap, and truncated/control-char-safe error logs (`1024/2048` chars).
- **Supply-Chain & Workflow Hardening:** Added `--require-hashes` pinned `.clusterfuzzlite/requirements.txt` and `.pth` editable build wiring in `.clusterfuzzlite/{Dockerfile,build.sh}` (resolving OpenSSF Scorecard `Pinned-Dependencies` alerts), added SLSA v1.2 build provenance (`actions/attest-build-provenance`), explicit `client.py`/`endpoint.py` implementation checks alongside `.pyi` stubs in `mypy --strict`, `set -o pipefail`, full 23-file wheel content verification, and PEP 440 RC (`vX.Y.ZrcN`) pre-release OIDC PyPI publishing in `.github/workflows/publish.yml`, added `SKIP: no-commit-to-branch` for `master` push runs in `.github/workflows/commit_checks.yaml`, replaced `http.client.HTTPSConnection` with host-validated `requests.get` in `scripts/harvest_fuzzer_dict.py`, added `O_NOFOLLOW`/`fstat` TOCTOU pinning in `ChunkedStreamer`, and grouped `github/codeql-action*` updates in `.github/dependabot.yml` with workflows aligned to `4.39.3`.

### Migration Notes (Upgrading from `v1.9.1`)

- **Slotted `Client` (`__slots__` without `__dict__`):** `BaseClient`, `Client`, and `AsyncClient` enforce strict `__slots__` for memory density and `slotscheck` safety. Setting ad-hoc attributes or monkeypatching methods directly on a `Client` instance (e.g., `client.api_call = ...` or `monkeypatch.setattr(client, "api_call", ...)`) raises `AttributeError`. Patch at the class level with `unittest.mock.patch.object(Client, "api_call", ...)`, patch `client.session.request`, or use `MockMailjetClient`.
- **Zero-Trust Ambient Environment Isolation (`Config.trust_env = False` by default):** `Client` and `AsyncClient` now default `Config.trust_env = False` so unvalidated ambient `HTTP_PROXY` / `HTTPS_PROXY` variables or `~/.netrc` files cannot silently redirect traffic or override explicit API credentials. Environments relying on ambient `HTTPS_PROXY`, `HTTP_PROXY`, `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`, or `~/.netrc` variables should opt in explicitly via `Client(auth=..., trust_env=True)` or `Config(trust_env=True)`.
- **HTTPS-Only Remote Mailjet Endpoints (`CWE-319`):** Unencrypted `http://` target/base URLs are permitted exclusively for local loopback hosts (`localhost`, `127.0.0.1`, `::1`); `mailjet.com` and `*.mailjet.com` strictly require `https://` (`http://` forward proxies tunneling `https://` via `HTTP CONNECT` remain supported).
- **Upcoming Python 3.10 End-of-Support (`v1.11.0`):** Because Python 3.10 reaches upstream EOL on October 31, 2026, `v1.10.x` is the last release series with `requires-python = ">=3.10"`; Python 3.10 support will be dropped in `v1.11.0` (`requires-python = ">=3.11"`).

### Pull Requests Merged

- PR #184: Release 1.10.0.
- PR #183: build(deps): bump oss-fuzz-base/base-builder-python from `6b2b3a7` to `21f6fab` in /.clusterfuzzlite.
- PR #181: build(deps): bump google/osv-scanner-action/osv-scanner-action from 2.7.0 to 2.7.1.
- PR #179: feat(async): add AsyncClient and AsyncEndpoint backed by httpx2.
- PR #177: feat(typing): add strict .pyi stubs, stateful Hypothesis rules, and mutation gates.
- PR #176: fix(builders): harden stream pagination, RFC 8058 builders, and PEP 440 semver.
- PR #175: perf(core): add lazy imports, `__slots__`, TLS context caching, and lazy sessions.
- PR #174: fix(security): harden TLS verification, streaming, redaction, and routing guards.
- PR #173: fix(ci): harden workflows, fuzz harness, and dev scripts for v1.9.2.
- PR #171: build(deps): bump github/codeql-action/analyze from 4.39.1 to 4.39.3.
- PR #170: build(deps): bump github/codeql-action/upload-sarif from 4.38.3 to 4.39.1.
- PR #169: build(deps): bump github/codeql-action/analyze from 4.38.3 to 4.39.1.
- PR #168: build(deps): bump pypa/gh-action-pypi-publish from 1.14.2 to 1.14.3.
- PR #167: build(deps): bump actions/setup-python from 7.0.0 to 7.1.0.
- PR #166: build(deps): bump ossf/scorecard-action from 2.4.4 to 2.5.0.
- PR #165: build(deps): bump github/codeql-action/upload-sarif from 4.38.2 to 4.38.3.
- PR #164: build(deps): bump google/osv-scanner-action/osv-scanner-action from 2.6.0 to 2.7.0.
- PR #163: build(deps): bump github/codeql-action/analyze from 4.38.2 to 4.38.3.
- PR #162: build(deps): bump actions/upload-artifact from 7.0.1 to 7.0.2.

## [1.9.1] - 2026-10-08

### Fixed

- **Premature Stream Termination:** Fixed auto-pagination in `Endpoint.stream()` aborting after the first page due to Mailjet's page-local `Total` metadata (`Total == len(Data)`). Iteration now continues across full pages until receiving a short or empty page (`len(data) < chunk_size`).
- **Stream Limit Parameter Normalization:** `Endpoint._normalize_stream_filters` now strips both `"limit"` and `"Limit"` from input filters so `chunk_size` strictly dictates the request page window.
- **Integration Webhook Collision:** Added idempotent pre-test cleanup to `test_live_eventcallbackurl_crud_lifecycle` to remove leftover `"open"` webhooks and avoid HTTP 400 `MJ18` uniqueness constraint failures.

### Added

- **API Ceiling Guardrail:** Enforced `Endpoint.MAX_LIMIT = 1000` to reject `chunk_size > 1000` with a descriptive `ValueError`, preventing silent page truncation from Mailjet's upstream 1,000-record limit.
- **Pagination Examples & CI Checks:** Added `stream_all_contacts` to `samples/contacts_sample.py`, and added live verification for `.stream()`, offset resumption, and multidict query filters to `samples/smoke_readme_runner.py`.
- **Pagination Unit Tests:** Added test coverage in `tests/unit/test_endpoint.py` verifying page-local totals across varied offsets, empty collection exits, casing normalization, and maximum limit rejections.

### Security

- **HTML Tag Bomb DoS Mitigation (CWE-400):** Introduced `SecurityGuard.MAX_TAG_COUNT = 10000` and tag-counting enforcement in `_SpamGuardParser` across all tag types and comments, raising `ValidationError` on nested tag flood attacks.
- **Security Policy Update:** Updated `SECURITY.md` supported releases table to designate versions `< 1.9.1` as end-of-life.

### Changed

- **Documentation:** Updated `README.md` with explicit examples comparing manual single-page `GET` queries (`Limit`, `Offset`, `Sort`) with lazy `.stream()` auto-pagination and stream resumption.
- **CI & Maintenance:** Reduced ClusterFuzzLite batch fuzzing schedule to monthly, clarified the security scan workflow schedule, and bumped pre-commit hook revisions (`commitizen`, `semgrep`, `typos`, `check-jsonschema`, `slotscheck`, `ruff`, and `mypy`).
- **Workflow Dependencies:** Upgraded GitHub Actions dependencies across CI workflows (`codeql-action`, `setup-miniconda`, `codecov-action`, and `osv-scanner-action`).

### Pull Requests Merged

- PR #161: build(deps): bump github/codeql-action/analyze from 4.38.1 to 4.38.2.
- PR #160: build(deps): bump github/codeql-action/upload-sarif from 4.38.1 to 4.38.2.
- PR #159: Release 1.9.1.
- PR #158: Fix stream pagination premature termination on page-local Total.
- PR #157: build(deps): bump github/codeql-action/analyze from 4.38.0 to 4.38.1.
- PR #156: build(deps): bump github/codeql-action/upload-sarif from 4.38.0 to 4.38.1.
- PR #155: build(deps): bump conda-incubator/setup-miniconda from 4.0.1 to 4.1.0.
- PR #154: build(deps): bump codecov/codecov-action from 7.0.0 to 7.1.1.
- PR #153: build(deps): bump google/osv-scanner-action/osv-scanner-action from 2.5.1 to 2.6.0.
- PR #152: build(deps): bump github/codeql-action/analyze from 4.37.9 to 4.38.0.
- PR #151: build(deps): bump github/codeql-action/upload-sarif from 4.37.9 to 4.38.0.

## [1.9.0] - 2026-09-14

### Added

- **Static O(1) Route Additions:** Registered missing static route definitions in `ROUTE_MAP` for `contactslist_csvdata` and `batchjob_csverror`.
- **Sub-Action Hyphenation:** Re-implemented native CamelCase-to-kebab-case transformation for sub-actions in `Endpoint.__init__` (e.g., `statistics_linkClick` $\\rightarrow$ `statistics/link-click`).
- **Stream Query Parameter Casting:** Added `Endpoint._cast_query_param` and `_normalize_stream_filters` to automatically parse and cast multidict query filter values (such as those from `urllib.parse.parse_qs`) to `int`, `float`, `bool`, `list`, `tuple`, or `set`.
- **Custom Headers Support:** Added optional `headers` parameter to `Endpoint.__call__`, `create()`, and `update()`.
- **Fuzz Dictionary Expansion:** Added route tokens, streaming keywords, HTML/XSS triggers, IDN tags, and secret patterns to `tests/fuzz/fuzzer.dict`.

### Changed

- **Stream Generator Termination:** Enhanced `Endpoint.stream()` to check `Total` from response bodies, automatically halting iteration when `current_offset + len(data) >= total`.
- **Redaction of Complex Types:** Expanded `RedactingFilter` to recursively sanitize `typing.NamedTuple` instances (preserving structure), objects with `model_dump()` (e.g., Pydantic models), `__dict__`-based instances, and `set`/`frozenset` collections.
- **Path Control Character Neutralization:** `SecurityGuard.sanitize_log_trace` now cleans unprintable ASCII control characters (`[\x00-\x1f\x7f]`) before whitespace normalization.
- **Email IDN Parsing:** Switched IDN extraction in `SecurityGuard.normalize_domain` to `rpartition("@")` and scoped exception interception directly to `UnicodeError`.
- **Sample Updates:** Refactored `samples/segments_sample.py` to use `campaigndraft` and updated `samples/smoke_readme_runner.py` health checks to use canonical endpoints `eventcallbackurl` and `template_contents`.

### Deprecated

- **Deprecation Advisory Mapping:** Introduced `DEPRECATION_ADVISORY` in `routes.py` to emit non-breaking `DeprecationWarning` notices pointing to recommended replacements:
  - `newsletter` and sub-resources (`newsletter_*`) $\\rightarrow$ `campaigndraft` / `campaigndraft_*`
  - Legacy statistics (`apikeytotals`, `campaignstatistics`, `liststatistics`, `domainstatistics`, etc.) $\\rightarrow$ `statcounters` and `statistics_recipientEsp`
  - Removed SDK alias `webhook` $\\rightarrow$ official REST resource `eventcallbackurl`
  - Legacy template endpoints (`template_update`, `templates_contents`) $\\rightarrow$ `template.update(id=...)` or `template_detailcontent` (v3) / `template_contents` (v1)

### Security

- **Strict Timeout Type Guard:** Explicitly blocked boolean flags (`True`/`False`) in `SecurityGuard.validate_timeout` to prevent coercion to numeric `1.0`/`0.0` seconds.
- **Regular File Validation (CWE-400):** Added explicit `Path.is_file()` verification in `SecurityGuard.check_file_size` before evaluating file stats.
- **Header Injection Screen (CWE-113):** Broadened header sanitization in `Client.api_call` to accept `Mapping[str, str | None]` and screen non-`None` values against CRLF injection patterns.

### Removed

- **ClusterFuzzLite Workflows:** Removed redundant `.github/workflows/cflite_build.yml` and `.github/workflows/cflite_cron.yml` CI tasks.

### Pull Requests Merged

- PR #150: Release 1.9.0.
- PR #149: Deprecate endpoints.
- PR #148: build(deps): bump github/codeql-action/upload-sarif from 4.37.7 to 4.37.9.
- PR #147: build(deps): bump github/codeql-action/analyze from 4.37.7 to 4.37.9.
- PR #146: build(deps): bump github/codeql-action/analyze from 4.37.6 to 4.37.7.
- PR #145: build(deps): bump github/codeql-action/upload-sarif from 4.37.6 to 4.37.7.
- PR #144: build(deps): bump google/osv-scanner-action/osv-scanner-action from 2.5.0 to 2.5.1.

## [1.8.0] - 2026-08-17

### Security

- **Secret Obfuscation (CWE-316):** Added `SecretAuth` transport adapter and recursive `RedactingFilter` to strictly prevent API credentials and sensitive payload data from leaking in memory dumps, tracebacks, or system logs.
- **SpamGuard Analysis:** Implemented internal HTML static analyzer (`_SpamGuardParser`) to preemptively intercept and block known XSS vectors (e.g., `<script>`, `onerror=`) before network dispatch.
- **Idempotency Fingerprinting:** Automatically generates a safe SHA-256 `Idempotency-Key` header for state-mutating requests (`POST`, `PUT`, `DELETE`) to prevent duplicate mutations during network retries.
- **Punycode IDN Support (RFC 3490):** Automatically normalizes Internationalized Domain Names (IDNs) in sender and recipient addresses via `SecurityGuard.normalize_domain` to prevent Unicode Homograph attacks.
- **Control Character & CRLF Validation (CWE-20, CWE-113):** Added strict rejection of unprintable ASCII control characters in HTTP headers and dynamic path segments (`SecurityGuard.sanitize_headers`, `SecurityGuard.sanitize_segment`).
- **SSRF & Transport Security (CWE-918, CWE-319):** Strictly enforces HTTPS scheme and authorized hostnames (`mailjet.com` or local test loopbacks) during `Config` initialization; enforces minimum TLS 1.2+ via `SecureHTTPAdapter`. Disabling TLS verification now strictly raises `ValueError`.
- **Resource Exhaustion Mitigations (CWE-400):** Capped `HTMLPart` and `TextPart` inputs at 5MB safe limits, validated numeric scalar/tuple timeouts (rejecting `NaN`, `Infinity`, and non-positive values), and enforced `chunk_size > 0` in generators.
- **Supply Chain & CI/CD Hardening:** Integrated Google's ClusterFuzzLite, Zizmor, OpenSSF Scorecard, and OSV-Scanner into the GitHub Actions pipeline. Expanded the Atheris coverage-guided fuzzing suite.

### Added

- **Memory-Safe File Chunking:** Introduced `ChunkedStreamer` to iteratively read and base64-encode large file attachments in 512KB chunks, preventing Out-Of-Memory (OOM) allocation spikes.
- **Jitter Retry Engine:** Implemented custom `JitterRetry` connection pooling policy utilizing exponential backoff and randomized full jitter for transient 429/5xx status codes to mitigate the "Thundering Herd" effect.
- **Fluent Builders:** Added `SendPayloadBuilder` to construct root Send API v3.1 payload wrappers (supporting `SandboxMode` and `Globals`) and `TemplateContentBuilder` for Content API payloads.
- **Inline Attachments:** Added `.attach_inline()` support to `MessageBuilder` for embedding inline images directly from disk.
- **Expanded Route Registry:** Added explicit $O(1)$ routing entries in `ROUTE_MAP` for Messages, Bulk Contact Management, Campaigns, Newsletters, Template Content, DNS verifications, and Analytics endpoints.
- **Fuzzer Seed Harvester:** Added dynamic corpus generation tool (`seed_harvester.py`) for automated security testing and schema discovery.

### Changed

- **O(1) Route Resolution:** Replaced dynamic `__getattr__` and procedural `if/elif` string concatenation chains with an immutable routing table (`ROUTE_MAP`) and dedicated fallback resolvers (`_resolve_registry_route`, `_resolve_dynamic_route`).
- **Domain Exception Mapping:** `Client._execute_request` now maps HTTP errors to specific domain exceptions (`MailjetAuthError`, `ApiRateLimitError`, `DoesNotExistError`, `ValidationError`, `ApiError`) with extracted response messages instead of returning raw error responses.
- **Stream Pagination Behavior:** `Endpoint.stream()` default `chunk_size` increased from 100 to 1000, and now respects user-supplied `Offset` parameters for stream resumption.
- **Memory Density (`__slots__`):** Standardized `__slots__` across `Endpoint`, `_BaseContentBuilder`, `MessageBuilder`, `SendPayloadBuilder`, and `TemplateContentBuilder` to reduce RAM footprint and accelerate attribute access.
- **Template Content Schema:** `TemplateContentBuilder` now generates standard kebab-case keys (`Text-part`, `Html-part`) matching the legacy v3 template endpoint expectations.
- **Builder Immutability:** `MessageBuilder.build()` and `TemplateContentBuilder.build()` return deep/shallow dictionary copies (`.copy()`) to prevent downstream payload mutation.
- **Payload Types:** Broadened `PayloadType` type alias in `mailjet_rest.types` to support `bytes` and `list[Any]` batch payloads.

### Deprecated

- **Legacy Serialization Parameters:** `ensure_ascii` and `data_encoding` arguments in `Endpoint.__call__`, `create()`, and `update()` emit `DeprecationWarning`; underlying `requests` handles JSON serialization natively.
- **Legacy Utility Functions:** `mailjet_rest.client.parse_response` and `mailjet_rest.client.logging_handler` emit `DeprecationWarning` in favor of standard `requests.Response` methods and standard logging.
- **Unbounded Timeouts:** Passing `timeout=None` emits a deprecation warning due to unbounded socket blocking risks (CWE-400).

### Removed

- **`Config.__getitem__` Routing Helper:** Removed undocumented dictionary-style routing accessor (`config[key]`) from `Config`; route resolution is fully managed by `ROUTE_MAP` and `Endpoint`.
- **Procedural Route Functions:** Removed obsolete procedural routing helpers (`_route_send`, `_route_csv`, `_route_data`, `_route_rest`) and `Endpoint._build_csv_url` in favor of centralized `_resolve_registry_route` and `_resolve_dynamic_route`.
- **`auth` Attribute Reflection:** Removed raw credentials exposure on `Client` instances to prevent accidental credential leakage in memory inspectors and debug traces.

### Fixed

- **Path Traversal Bypass (CWE-22):** Explicitly sanitized `action_id` and dynamic path segments in legacy routing fallbacks (`_resolve_dynamic_route`) to prevent unescaped directory traversal execution.
- **Legacy Serialization for Lists:** Fixed `ensure_ascii` and `data_encoding` fallbacks in `Endpoint.__call__` to correctly serialize list batch payloads.
- **Stream None Offset Crash:** Fixed `TypeError` in `Endpoint.stream()` when evaluating empty or `None` offsets.
- **Builder Variable Serialization:** Handled non-serializable objects (such as `datetime` and `UUID`) in `MessageBuilder.build()` via `default=str` during variable length verification.

### Pull Requests Merged

- PR #135: Modernize SDK architecture, add fluent builders, implement O(1) routing, and harden OWASP security guardrails.
- PR #142 - build(deps): bump ossf/scorecard-action from 2.4.0 to 2.4.4.
- PR #141 — build(deps): bump github/codeql-action/analyze from 4.37.3 to 4.37.6 by @dependabot.
- PR #140 — build(deps): bump actions/upload-artifact from 4.3.3 to 7.0.1 by @dependabot.
- PR #139 — build(deps): bump codecov/codecov-action from 4.5.0 to 7.0.0 by @dependabot.
- PR #138 — build(deps): bump github/codeql-action/upload-sarif from 4.37.3 to 4.37.6 by @dependabot.

## [1.7.0] - 2026-06-10

### Security

- **Enterprise Runtime Security:** Added opt-in PEP 578 Audit Hooks (`sys.addaudithook`) via `Config.enable_security_audit` to track runtime network events.
- **Path Traversal Mitigation:** Implemented strict input sanitization using `urllib.parse.quote(safe="")` across endpoints to block directory traversal attacks.
- **Centralized Security Control:** Centralized path and string checks inside `SecurityGuard.sanitize_segment` to stop CRLF injection and traversal attempts across all requests.
- Pipeline validation: Added Google's `osv-scanner` and turned `pip-audit` into a strict, standalone task inside the GitHub Actions pipeline.
- Static analysis: Expanded Semgrep scans to cover insecure transports and connected the custom Bandit configuration file straight into CI gates.
- Fuzz testing: Integrated the `Atheris` coverage-guided fuzzing tool into development routines via a unified `manage.sh fuzz_all` script.

### Added

- **Static O(1) Routing:** Replaced procedural dynamic routing with an immutable `ROUTE_MAP` registry to process endpoints instantly and remove lookup overhead.
- **Zero-Leak Sandbox Mode:** Introduced a `dry_run=True` client initialization parameter to safely mock mutations locally without sending real network traffic.
- **Lazy Pagination:** Added a `.stream()` generator method on endpoints to handle records automatically without manual pagination loops.
- Fluent payload builders: Introduced `MessageBuilder` and `TemplateContentBuilder` to easily construct and validate complex API requests.
- Custom domain exceptions: Created a dedicated error layer with clear exceptions like `ValidationError` and `MailjetAuthError` to eliminate broad exception silencing.
- Explicit type safety: Developed a complete `types.py` definition layer to remove MyPy type blindness across internal utilities.
- URL templating engine: Added a dynamic path interpolation engine to handle multi-level REST endpoints smoothly.
- Testing topology: Split tests into separate, dedicated environments for unit (fully offline), integration (live), regression, and fuzzing suites.
- Structured telemetry: Enhanced internal logging to record structured API request payloads clearly.

### Changed

- **Architectural Refactoring:** Split the monolithic core file into single-responsibility modules and deployed `__slots__` across core objects to optimize the overall memory footprint.
- Internal performance tuning: Refactored core string operations to reduce cold-boot overhead by roughly 29ms.
- Signature flexibility: Relaxed internal route handler parameters to support optional name identifiers.
- Pipeline workflows: Configured pre-commit hooks to force validation over the entire repository context instead of only checking staged file fragments.
- Infrastructure updates: Upgraded core GitHub Actions dependencies to modern release versions and aligned workspace triggers.
- Development docs: Updated optimization benchmarks and performance profiling instructions.

### Fixed

- Legacy compatibility: Restored parity with old exceptions and dynamic routing mechanics to keep integration completely seamless for existing users.

### Pull Requests Merged

- [PR_129](https://github.com/mailjet/mailjet-apiv3-python/pull/129) - Use hyphen in the package name in readme.
- [PR_130](https://github.com/mailjet/mailjet-apiv3-python/pull/130) - refactor: Modernize SDK architecture, harden security, and enable O(1) routing.
- [PR_131](https://github.com/mailjet/mailjet-apiv3-python/pull/131) - Release 1.7.0.

## [1.6.0] - 2026-04-27

### Security

- **CWE-22 (Prevented Path Traversal):** Prevented vulnerabilities by enforcing strict URL encoding (`urllib.parse.quote`) on all dynamically injected path parameters (`id` and `action_id`).
- **CWE-113 (CRLF Injection):** Added strict header validation to block HTTP Request Smuggling.
- **CWE-117 (Log Forging):** Implemented mandatory sanitization of telemetry data.
- **CWE-316 (Secret Leakage):** Enhanced `__repr__` and `__str__` to prevent sensitive data from appearing in stack traces.
- **CWE-319 (Cleartext transmission):** Prevented by enforcing strict `api_url` scheme validation (`https`) and hostname presence during `Config` initialization.
- **CWE-601 (Open Redirect):** Hard-disabled automatic redirects (`allow_redirects=False`) for all API calls.
- **CWE-918 (SSRF):** Added hostname validation to prevent credential exfiltration to non-Mailjet domains.
- Added comprehensive security scanning to the CI/CD pipeline (`bandit`, `semgrep`, `gitleaks`, `detect-secrets`).
- Updated `SECURITY.md` policy to clarify supported active branches.

### Added

- Official support for Python 3.14 (added to CI test matrix and PyPI classifiers).
- Runtime dependency `typing-extensions>=4.7.1` for Python versions `<3.11` to support modern type hinting.
- Context Managers (Resource Management): The `Client` now supports the `with` statement (`__enter__` / `__exit__`) for automatic TCP connection pooling and socket cleanup, preventing resource leaks.
- New `mailjet_rest.utils.guardrails` module for centralized security and routing validation.
- `sanitize_log_trace` utility to protect against Log Forging attacks.
- Proactive `UserWarning` for insecure TLS configurations and unencrypted HTTP proxies.
- Smart Telemetry: The SDK now automatically extracts Mailjet Trace IDs (`CustomID`, `Campaign`, `TemplateID`) from payloads and headers, injecting them into debug logs for easier correlation with the Mailjet Dashboard.
- Executable Documentation: Added `samples/smoke_readme_runner.py` as a dynamic test suite to guarantee all `README.md` examples are continuously validated and functional against the live API.
- Developer Experience (DX) Guardrails: The SDK now logs explicit warnings when encountering ambiguous routing configurations (e.g., using the singular `template` resource on Content API `v1`, or attempting to route the Send API outside of `v3`/`v3.1`).
- Content API (v1): Native `multipart/form-data` upload support using the `requests` `files` kwarg for the `data_images` endpoint.
- Safe Exceptions: Network errors are now safely encapsulated in custom `mailjet_rest` exceptions (`TimeoutError`, `CriticalApiError`, `ApiError`).
- Native Logging: Centralized HTTP status and debug logging in `api_call` using standard Python `logging`.
- IDE Autocompletion: Overrode `__dir__` in the core `Client` to expose high-traffic dynamic endpoints (e.g., `.contact`, `.send`, `.campaigndraft`) directly to IDE autocompletion engines (VS Code, PyCharm).
- Validated and added explicit test coverage for Issue #97, proving `TemplateLanguage` and `Variables` are correctly serialized by the SDK.

### Changed

- **Performance:** Optimized dynamic routing by introducing an instance-level `_endpoint_cache`, resulting in a ~47x speedup for endpoint resolution.
- **Performance:** Reduced RAM footprint and garbage collection overhead by implementing `__slots__` across core `Client`, `Config`, and `Endpoint` classes.
- **Performance:** Optimized API call overhead by replacing dynamic header generation with `types.MappingProxyType` (`_JSON_HEADERS`, `_TEXT_HEADERS`) and moving the retry configuration to a `ClassVar`.
- **Performance:** Improved cold boot initialization time by replacing regex (`re.match`) with native string manipulation (`.split()`) in `mailjet_rest/utils/version.py`.
- Test Suite Modernization: Migrated from legacy `unittest` monolith to `pytest`, segregated into `tests/unit/` (offline) and `tests/integration/` (live network), adhering to the AAA (Arrange, Act, Assert) pattern.
- CI/CD Optimization: Drastically improved GitHub Actions speed and reliability by implementing native pip dependency caching (`cache: 'pip'`) and isolated wheel installation tests.
- Refactored `Client` and `Config` using `@dataclass` and `requests.Session` for robust connection pooling on multiple sequential requests.
- Refactored `Endpoint._build_url` cyclomatic complexity by extracting pure `@staticmethod` helpers (`_build_csv_url`, `_check_dx_guardrails`) to satisfy strict static analysis.
- Expanded `pre-commit` hooks for robust security and formatting (ruff, mypy, pyright, typos, bandit, semgrep).
- Defined explicit public module interfaces using `__all__` to prevent namespace pollution.
- Cleaned up local development environments (`environment-dev.yaml`) and pinned sub-dependencies for stable CI pipelines.
- Tooling Consolidation: Completely migrated to Ruff as the single source of truth for linting and formatting, purging legacy tools (Black, Flake8, Pylint, Pydocstyle) from `pyproject.toml` and Conda environments.
- Documentation: Rewrote `README.md` to highlight modern DX configurations, including Context Managers, robust Error Handling, and Smart Telemetry.

### Deprecated

- Passing `timeout=None` to allow infinite socket blocking is deprecated to mitigate CWE-400. Explicit timeouts will be strictly enforced in v2.0.
- Legacy HTTP exception classes (`AuthorizationError`, `ApiRateLimitError`, `DoesNotExistError`, `ValidationError`, `ActionDeniedError`). The SDK natively returns the `requests.Response` object for standard HTTP status codes.
- The legacy `ensure_ascii` and `data_encoding` arguments in the `create` and `update` method signatures. The underlying `requests` library handles UTF-8 serialization natively.
- The `parse_response` and `logging_handler` utility functions. Logging is now integrated cleanly and automatically via Python's standard `logging` library. See the `README` for the new 2-line setup.

### Removed

- Root `test.py` monolith (replaced by a modular `test/` directory structure).
- Redundant class constants (`API_REF`, `DEFAULT_API_URL`).

### Fixed

- Fixed `statcounters` required filters (explicitly added the `CounterTiming` parameter).

### Pull Requests Merged

- [PR_125](https://github.com/mailjet/mailjet-apiv3-python/pull/125) - Refactor client.
- [PR_126](https://github.com/mailjet/mailjet-apiv3-python/pull/126) - build(deps): bump conda-incubator/setup-miniconda from 3.3.0 to 4.0.1
- [PR_128](https://github.com/mailjet/mailjet-apiv3-python/pull/128) - Release 1.6.0.
- [PR_129](https://github.com/mailjet/mailjet-apiv3-python/pull/129) - Use hyphen in the package name in readme.

## [1.5.1] - 2025-07-14

### Removed

- Remove `*/_version.py` from `.gitignore`

### Changed

- Improve a conda recipe

### Pull Requests Merged

- [PR_124](https://github.com/mailjet/mailjet-apiv3-python/pull/124) - Release 1.5.1

## [1.5.0] - 2025-07-11

### Added

- Add class `TestCsvImpor` with a test suite for testing CSV import functionality to `test.py`
- Add `types-requests` to `mypy`'s `additional_dependencies` in `pre-commit` hooks
- Add `pydocstyle` pre-commit's hook
- Add `*/_version.py` to `.gitignore`

### Fixed

- Fix a csvimport error 'List index (0) out of bounds': renamed `json_data` back to `data`. Corrected behavior broken since v1.4.0

### Changed

- Update pre-commit hooks to the latest versions
- Breaking changes: drop support for Python 3.9
- Import Callable from collections.abc
- Improve a conda recipe
- Update `README.md`

### Security

- Add the Security Policy file `SECURITY.md`
- Use `permissions: contents: read` in all CI workflow files explicitly
- Use commit hashes to ensure reproducible builds
- Update pinning for runtime dependency `requests >=2.32.4`

### Pull Requests Merged

- [PR_120](https://github.com/mailjet/mailjet-apiv3-python/pull/120) - Fix a csvimport error 'List index (0) out of bounds'
- [PR_123](https://github.com/mailjet/mailjet-apiv3-python/pull/123) - Release 1.5.0

## [1.4.0] - 2025-05-07

### Added

- Enabled debug logging
- Support for Python >=3.9,\<3.14
- CI Automation (commit checks, issue-triage, PR validation, publish)
- Issue templates for bug report, feature request, documentation
- Type hinting
- Docstrings
- A conda recipe (meta.yaml)
- Package management stuff: pyproject.toml, .editorconfig, .gitattributes, .gitignore, .pre-commit-config.yaml, Makefile, environment-dev.yaml, environment.yaml
- Linting: py.typed
- New samples
- New tests

### Changed

- Update README.md
- Improved tests

### Removed

- requirements.txt and setup.py are replaced by pyproject.toml
- .travis.yml was obsolete

### Pull Requests Merged

- [PR_105](https://github.com/mailjet/mailjet-apiv3-python/pull/105) - Update README.md, fix the license name in setup.py
- [PR_107](https://github.com/mailjet/mailjet-apiv3-python/pull/107) - PEP8 enabled
- [PR_108](https://github.com/mailjet/mailjet-apiv3-python/pull/108) - Support py>=39,\<py313
- [PR_109](https://github.com/mailjet/mailjet-apiv3-python/pull/109) - PEP 484 enabled
- [PR_110](https://github.com/mailjet/mailjet-apiv3-python/pull/110) - PEP 257 enabled
- [PR_111](https://github.com/mailjet/mailjet-apiv3-python/pull/111) - Enable debug logging
- [PR_114](https://github.com/mailjet/mailjet-apiv3-python/pull/114) - Update README
- [PR_115](https://github.com/mailjet/mailjet-apiv3-python/pull/115) - Add a conda recipe
- [PR_116](https://github.com/mailjet/mailjet-apiv3-python/pull/116) - Improve CI Automation and package management
- [PR_117](https://github.com/mailjet/mailjet-apiv3-python/pull/117) - Release 1.4.0

## Version 1.3.4 (2020-10-20) - Public Release

**Closed issues:**

- Response 400 error [#59](https://github.com/mailjet/mailjet-apiv3-python/issues/59)
- Lib expected to work on py3.7? [#48](https://github.com/mailjet/mailjet-apiv3-python/issues/48)
- FromTS-ToTS filter does not work for GET /message [#47](https://github.com/mailjet/mailjet-apiv3-python/issues/47)
- import name Client [#33](https://github.com/mailjet/mailjet-apiv3-python/issues/33)
- proxy dict [#23](https://github.com/mailjet/mailjet-apiv3-python/issues/23)
- Too many 500 [#19](https://github.com/mailjet/mailjet-apiv3-python/issues/19)
- ImportError: cannot import name Client [#16](https://github.com/mailjet/mailjet-apiv3-python/issues/16)
- Add a "date" property on pypi [#15](https://github.com/mailjet/mailjet-apiv3-python/issues/15)
- Django support [#9](https://github.com/mailjet/mailjet-apiv3-python/issues/9)

**Merged pull requests:**

- Update README.md [#44](https://github.com/mailjet/mailjet-apiv3-python/pull/44) ([Hyask](https://github.com/Hyask))
- new readme version with standardized content [#42](https://github.com/mailjet/mailjet-apiv3-python/pull/42) ([adamyanliev](https://github.com/adamyanliev))
- fix page [#41](https://github.com/mailjet/mailjet-apiv3-python/pull/41) ([adamyanliev](https://github.com/adamyanliev))
- Fix unit tests for new API address [#37](https://github.com/mailjet/mailjet-apiv3-python/pull/37) ([todorDim](https://github.com/todorDim))
- Fix URL slicing, update version in unit test [#36](https://github.com/mailjet/mailjet-apiv3-python/pull/36) ([todorDim](https://github.com/todorDim))
- Add support for domain specific api url, update requests module, remove python 2.6 support [#34](https://github.com/mailjet/mailjet-apiv3-python/pull/34) ([todorDim](https://github.com/todorDim))
- add versioning section [#32](https://github.com/mailjet/mailjet-apiv3-python/pull/32) ([adamyanliev](https://github.com/adamyanliev))
- Update README.md [#31](https://github.com/mailjet/mailjet-apiv3-python/pull/31) ([mskochev](https://github.com/mskochev))
- Fix README.md [#30](https://github.com/mailjet/mailjet-apiv3-python/pull/30) ([MichalMartinek](https://github.com/MichalMartinek))

## [v1.3.2](https://github.com/mailjet/mailjet-apiv3-python/tree/v1.3.2) (2018-11-19)

[Full Changelog](https://github.com/mailjet/mailjet-apiv3-python/compare/v1.3.1...v1.3.2)

**Merged pull requests:**

- Add action_id to get [#29](https://github.com/mailjet/mailjet-apiv3-python/pull/29) ([mskochev](https://github.com/mskochev))
- Add action_id to get, increase minor version [#28](https://github.com/mailjet/mailjet-apiv3-python/pull/28) ([todorDim](https://github.com/todorDim))

## [v1.3.1](https://github.com/mailjet/mailjet-apiv3-python/tree/v1.3.1) (2018-11-13)

[Full Changelog](https://github.com/mailjet/mailjet-apiv3-python/compare/v1.3.0...v1.3.1)

**Closed issues:**

- How to add a contact to a list [#22](https://github.com/mailjet/mailjet-apiv3-python/issues/22)
- Impossible to know what is wrong [#20](https://github.com/mailjet/mailjet-apiv3-python/issues/20)
- wrong version number [#13](https://github.com/mailjet/mailjet-apiv3-python/issues/13)
- example missing / not working [#11](https://github.com/mailjet/mailjet-apiv3-python/issues/11)
- Remove 'Programming Language :: Python :: 3.2', from setup.py [#10](https://github.com/mailjet/mailjet-apiv3-python/issues/10)

**Merged pull requests:**

- Features/add action [#27](https://github.com/mailjet/mailjet-apiv3-python/pull/27) ([todorDim](https://github.com/todorDim))
- Fix action_id [#26](https://github.com/mailjet/mailjet-apiv3-python/pull/26) ([mskochev](https://github.com/mskochev))
- Pass action id, change build_url to accept both number and string [#25](https://github.com/mailjet/mailjet-apiv3-python/pull/25) ([todorDim](https://github.com/todorDim))
- README: Fix grammar [#18](https://github.com/mailjet/mailjet-apiv3-python/pull/18) ([bfontaine](https://github.com/bfontaine))
- Fix issue #13 [#14](https://github.com/mailjet/mailjet-apiv3-python/pull/14) ([latanasov](https://github.com/latanasov))
- Improve Package version [#12](https://github.com/mailjet/mailjet-apiv3-python/pull/12) ([jorgii](https://github.com/jorgii))

## [v1.3.0](https://github.com/mailjet/mailjet-apiv3-python/tree/v1.3.0) (2017-05-31)

[Full Changelog](https://github.com/mailjet/mailjet-apiv3-python/compare/v1.2.2...v1.3.0)

**Closed issues:**

- SSL certificate validation disabled [#7](https://github.com/mailjet/mailjet-apiv3-python/issues/7)
- No license? [#6](https://github.com/mailjet/mailjet-apiv3-python/issues/6)

**Merged pull requests:**

- Api version kwargs [#8](https://github.com/mailjet/mailjet-apiv3-python/pull/8) ([jorgii](https://github.com/jorgii))
- fix unresolved variable inside build_headers [#4](https://github.com/mailjet/mailjet-apiv3-python/pull/4) ([vparitskiy](https://github.com/vparitskiy))

## [v1.2.2](https://github.com/mailjet/mailjet-apiv3-python/tree/v1.2.2) (2016-06-21)

[Full Changelog](https://github.com/mailjet/mailjet-apiv3-python/compare/v1.0.6...v1.2.2)

**Merged pull requests:**

- Fix mixed indent type [#3](https://github.com/mailjet/mailjet-apiv3-python/pull/3) ([Malimediagroup](https://github.com/Malimediagroup))

## [v1.0.6](https://github.com/mailjet/mailjet-apiv3-python/tree/v1.0.6) (2016-06-20)

[Full Changelog](https://github.com/mailjet/mailjet-apiv3-python/compare/v1.0.4...v1.0.6)

**Merged pull requests:**

- Fix bug in delete method [#2](https://github.com/mailjet/mailjet-apiv3-python/pull/2) ([kidig](https://github.com/kidig))
- Include packages in setup.py [#1](https://github.com/mailjet/mailjet-apiv3-python/pull/1) ([cheungpat](https://github.com/cheungpat))

## [v1.0.4](https://github.com/mailjet/mailjet-apiv3-python/tree/v1.0.4) (2015-11-19)

[Full Changelog](https://github.com/mailjet/mailjet-apiv3-python/compare/v1.0.3...v1.0.4)

## [v1.0.3](https://github.com/mailjet/mailjet-apiv3-python/tree/v1.0.3) (2015-10-13)

[Full Changelog](https://github.com/mailjet/mailjet-apiv3-python/compare/19cf9a00a948e84de4842b51b0336e978f7a849f...v1.0.3)

\* *This Changelog was automatically generated by [github_changelog_generator](https://github.com/github-changelog-generator/github-changelog-generator)*

[1.10.0]: https://github.com/mailjet/mailjet-apiv3-python/compare/v1.9.1...v1.10.0
[1.11.0]: https://github.com/mailjet/mailjet-apiv3-python/compare/v1.10.0...v1.11.0
[1.11.1]: https://github.com/mailjet/mailjet-apiv3-python/compare/v1.11.0...v1.11.1
[1.12.0]: https://github.com/mailjet/mailjet-apiv3-python/compare/v1.11.1...v1.12.0
[1.4.0]: https://github.com/mailjet/mailjet-apiv3-python/releases/tag/v1.4.0
[1.5.0]: https://github.com/mailjet/mailjet-apiv3-python/releases/tag/v1.5.0
[1.5.1]: https://github.com/mailjet/mailjet-apiv3-python/releases/tag/v1.5.1
[1.6.0]: https://github.com/mailjet/mailjet-apiv3-python/releases/tag/v1.6.0
[1.7.0]: https://github.com/mailjet/mailjet-apiv3-python/releases/tag/v1.7.0
[1.8.0]: https://github.com/mailjet/mailjet-apiv3-python/releases/tag/v1.8.0
[1.9.0]: https://github.com/mailjet/mailjet-apiv3-python/releases/tag/v1.9.0
[1.9.1]: https://github.com/mailjet/mailjet-apiv3-python/compare/v1.9.0...v1.9.1
[unreleased]: https://github.com/mailjet/mailjet-apiv3-python/compare/v1.12.0...HEAD
