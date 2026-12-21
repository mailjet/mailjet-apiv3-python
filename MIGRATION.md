# Migration Guide

## Upgrading from `v1.11.x` to `v1.12.0`

- **Zero Breaking Changes (`scripts/check_semver_surface.py --check`):** `v1.12.0` maintains 100% 1.x backward compatibility across public exports, call signatures, `__slots__` (including `Endpoint.__call__`, `Endpoint.stream`, and `WebhookVerificationError`), exception MRO, `.pyi` stubs, and `ROUTE_MAP`, enforced automatically by `scripts/check_semver_surface.py --check`.
- **Free-Threaded CPython `3.14t` Synchronization & `AsyncClient` Close Guard:** `mailjet_rest._httpx_compat` (`_httpx2_cache` lock-outside-import + atomic CAS) and PEP 562 lazy module attribute binding across `mailjet_rest/__init__.py`, `client.py`, `endpoint.py`, `utils/__init__.py`, `utils/guardrails.py`, and `utils/html_guard.py` are synchronized for free-threaded CPython `3.14t`, with expanded `3.14t` `[async,tests]`, `slotscheck`, and contract CI coverage. `AsyncClient._execute_request` now enforces `self._closed` at entry (raising `RuntimeError` on `isolated=True` requests after `await client.aclose()`), and `build_httpx2_transport` fails closed (`ValueError`) if `ssl_context` is combined with `cert` (while falling back to `get_secure_ssl_context(ca_bundle)` when a per-call `ca_bundle` is supplied without `cert`).
- **Ongoing `orjson` Quarantine (`CERT VU#691395`), Conda Constraint & Security Floor:** Upstream `orjson` latest on PyPI remains `3.13.0`. `mailjet-rest[speedups]` stays empty, `mailjet_rest._json` rejects both `orjson <= 3.13.0` and PEP 440 pre-release/dev builds (`3.13.1rc1`, `3.13.1a1`, `3.13.1dev0`), `conda.recipe/meta.yaml` constrains `orjson >=3.13.1`, and `SECURITY.md` sets `< 1.12.0` as unsupported, attested in `security/mailjet-rest.openvex.json` and validated via `scripts/stamp_sbom.py --check-vex` / `--vex`.

## Upgrading from `v1.11.0` to `v1.11.1`

`v1.11.1` is a **drop-in hotfix release** with zero breaking runtime, signature, or typing changes.

- **Fixes #212 (Python 3.15 + OpenSSL `< 3.5`):** Restores compatibility when Python 3.15 is linked against OpenSSL older than 3.5 (such as Ubuntu 24.04 LTS / Heroku-24 shipping `OpenSSL 3.0.13`), where `ssl.SSLContext.get_groups()` raises `NotImplementedError` ([What's New in Python 3.15 — ssl](https://docs.python.org/3/whatsnew/3.15.html#ssl)). Deployments that temporarily pinned `mailjet-rest==1.10.0` can unpin and upgrade directly to `v1.11.1`.
- **Fail-Closed TLS Invariants Unchanged:** Falling back to the TLS backend's default key-exchange groups preserves the TLS 1.2+ floor (`CWE-326`), `CERT_REQUIRED`, hostname verification (`CWE-295`), and `OP_NO_COMPRESSION`.
- **OpenSSL Runtime Recommendation:** `OpenSSL 3.0.13` shipped upstream on 30 January 2024 ([OpenSSL 3.0 Series Release Notes](https://openssl-library.org/news/openssl-3.0-notes/)), and upstream **OpenSSL 3.0 LTS** reached End-of-Life on **7 September 2026** ([OpenSSL Release Strategy](https://openssl-library.org/roadmap/)). Distro-maintained OpenSSL 3.0 builds (such as Ubuntu 24.04 LTS security backports) continue to work on `v1.11.1`, while linking Python 3.15 against **OpenSSL 3.5+ LTS** is recommended for active upstream OpenSSL support, `SSLContext.get_groups()` introspection, and hybrid post-quantum key exchange (`SecP384r1MLKEM1024`, `X25519MLKEM768`).

## Upgrading from `v1.10.x` to `v1.11.0`

`v1.11.0` has **no breaking runtime API changes** compared to `v1.10.x` (the sole compatibility floor change is dropping EOL Python `< 3.11` via `requires-python = ">=3.11"`). All synchronous `Client` callers, `AsyncClient` callers, builders, `warn_unclosed=False` default, `mailjet-apiv3-python/<version>` `User-Agent`, and `mailjet_rest.utils.guardrails` / `mailjet_rest.webhooks` imports remain 100% backward-compatible.

### 1. Python 3.11+ Minimum Requirement & Optional Extras (`[async]`, `[speedups]` Quarantine)

- **Python `>= 3.11`:** Python 3.10 reached upstream End-of-Life on October 31, 2026. `v1.11.0` requires Python `3.11`–`3.15` (including free-threaded `3.14t` for base sync installs).
- **Optional Async (`mailjet-rest[async]`):** Bumped minimum `httpx2 >= 2.7.0` (`mailjet_rest._httpx_compat.HAS_HTTPX2` is available for runtime capability checks). Sync-only callers (`pip install mailjet-rest`) continue to require only `requests`, and `AsyncClient` raises a clear `ImportError` when `httpx2` is absent.
- **JSON Speedups (`mailjet-rest[speedups]` & `CERT VU#691395` Quarantine):** The `[speedups]` extra is temporarily empty while upstream patches `CERT VU#691395` (`PYSEC-2026-4403..4406` in `orjson <= 3.13.0`). At runtime, `mailjet_rest._json` quarantines `orjson < 3.13.1` (`HAS_ORJSON = False`) to the standard library `json` module and automatically enables the `orjson` fast-path once `orjson >= 3.13.1` is installed (falling back to stdlib `json` on >64-bit integers).

### 2. Client Lifecycle & Configuration (`warn_unclosed`, `user_agent`, `ssl_context`)

- **Opt-In Unclosed Client Leak Warnings (`warn_unclosed=False` default & `BaseClient.__del__` replacement):**
  `warn_unclosed` remains `False` by default for full `v1.10.0` backward compatibility. `BaseClient.__del__` has been replaced by a cycle-free `weakref.finalize` guard: pass `warn_unclosed=True` to `Client`, `AsyncClient`, or `Config` to emit a `ResourceWarning` if a client is garbage-collected without exiting a context manager (`with` / `async with`) or calling `.close()` / `.aclose()`.
- **Custom User-Agent Prefix (`user_agent`):**
  The default `User-Agent` remains `mailjet-apiv3-python/v<version>`. Pass `user_agent="my-service/1.0"` to `Client`, `AsyncClient`, or `Config` to prepend a CRLF-validated application prefix (`"my-service/1.0 mailjet-apiv3-python/v<version>"`).
- **Custom `ssl_context`, Secret Redaction & CNSA 2.0 / PQC TLS Hardening:**
  Pass a custom stdlib `ssl.SSLContext` (`ssl_context=...`) to `Client`, `AsyncClient`, or `Config` (`repr(config)` automatically masks sensitive proxy/credential fields). `SecurityGuard.create_tls_context()` uses pure stdlib `ssl` and prioritizes ML-KEM hybrid and P-384+ key-exchange groups when supported by OpenSSL, with `MAILJET_TLS_STRICT_PQC=1` (or `allow_256bit_ecc=False`) available to disable standalone 256-bit curves.

### 3. Stream-Rewind Retry Safety

When `files` or `data` contains seekable file-like streams, `Endpoint` and `AsyncEndpoint` snapshot each stream's initial offset before the first attempt and rewind to that offset before every retry. When a request attaches an unseekable stream (`seekable() == False` or missing `seek()`/`tell()`), the client skips retries automatically so it never sends truncated or corrupted payloads.

### 4. Webhook Verification & `MockMailjetClient` Enhancements

- **One-Step Webhook Payload Helpers (`mailjet_rest.webhooks`):**
  `verify_webhook_payload(payload, webhook_secret, headers=headers) -> bool` enforces HMAC-SHA256 verification, replay-window bounds, and `MAX_WEBHOOK_PAYLOAD_BYTES` (returning `False` on missing, invalid, expired, or oversized untrusted inputs), while `parse_webhook_event()` returns `dict[str, Any]` and `parse_webhook_batch()` returns `list[dict[str, Any]]` (raising `WebhookVerificationError` on malformed or oversized payloads; use `WebhookEvent.from_dict(...)` for slotted `WebhookEvent` instances):
  ```python
  from typing import Any

  from mailjet_rest import (
      MAX_WEBHOOK_PAYLOAD_BYTES,
      WebhookEvent,
      WebhookVerificationError,
      parse_webhook_batch,
      parse_webhook_event,
      verify_webhook_payload,
  )

  if verify_webhook_payload(raw_body, signing_secret, headers=request_headers):
      raw_events: list[dict[str, Any]] = parse_webhook_batch(raw_body)
      events = [WebhookEvent.from_dict(item) for item in raw_events]
  ```
- **Enhanced `MockMailjetClient` (`mailjet_rest.testing`):**
  Supports `queue_response()`, `set_route_response()`, `sent_requests`, `calls_for()`, the `last_request` property, `assert_called_once()`, `reset()`, and both sync and async `.stream()` pagination.
