# Migration Guide

## Upgrading from `v1.10.x` to `v1.11.0`

`v1.11.0` has **no breaking runtime API changes** compared to `v1.10.x` (the sole compatibility floor change is dropping EOL Python `< 3.11` via `requires-python = ">=3.11"`). All synchronous `Client` callers, `AsyncClient` callers, builders, `warn_unclosed=False` default, `mailjet-apiv3-python/<version>` `User-Agent`, and `mailjet_rest.utils.guardrails` / `mailjet_rest.webhooks` imports remain 100% backward-compatible.

### 1. Python 3.11+ Minimum Requirement & Optional Extras (`[async]`, `[speedups]`)

- **Python `>= 3.11`:** Python 3.10 reached upstream End-of-Life on October 31, 2026. `v1.11.0` requires Python `3.11`–`3.15` (including free-threaded `3.14t` for base sync installs).
- **Optional Async (`mailjet-rest[async]`):** Bumped minimum `httpx2 >= 2.7.0` (`mailjet_rest._httpx_compat.HAS_HTTPX2` is available for runtime capability checks). Sync-only callers (`pip install mailjet-rest`) continue to require only `requests`, and `AsyncClient` raises a clear `ImportError` when `httpx2` is absent.
- **JSON Speedups (`mailjet-rest[speedups]`):** Uses `orjson >= 3.10.0` via `mailjet_rest._json` when installed and transparently falls back to the standard library `json` module when absent or on edge-case payloads (such as integers exceeding 64 bits).

### 2. Client Lifecycle & Configuration (`warn_unclosed`, `user_agent`, `ssl_context`)

- **Opt-In Unclosed Client Leak Warnings (`warn_unclosed=False` default):**
  `warn_unclosed` remains `False` by default for full `v1.10.0` backward compatibility. Pass `warn_unclosed=True` to `Client`, `AsyncClient`, or `Config` to attach a `weakref.finalize` guard that emits a `ResourceWarning` if a client is garbage-collected without exiting a context manager (`with` / `async with`) or calling `.close()` / `.aclose()`.
- **Custom User-Agent Prefix (`user_agent`):**
  The default `User-Agent` remains `mailjet-apiv3-python/<version>`. Pass `user_agent="my-service/1.0"` to `Client`, `AsyncClient`, or `Config` to prepend a CRLF-validated application prefix (`"my-service/1.0 mailjet-apiv3-python/<version>"`).
- **Custom `ssl_context`, Secret Redaction & CNSA 2.0 / PQC TLS Hardening:**
  Pass a custom stdlib `ssl.SSLContext` (`ssl_context=...`) to `Client`, `AsyncClient`, or `Config` (`repr(config)` automatically masks sensitive proxy/credential fields). `SecurityGuard.create_tls_context()` uses pure stdlib `ssl` and prioritizes ML-KEM hybrid and P-384+ key-exchange groups when supported by OpenSSL, with `MAILJET_TLS_STRICT_PQC=1` (or `allow_256bit_ecc=False`) available to disable standalone 256-bit curves.

### 3. Stream-Rewind Retry Safety

When `files` contains seekable file-like streams, `Endpoint` and `AsyncEndpoint` snapshot each stream's initial offset before the first attempt and rewind back to that offset before every retry attempt. If an unseekable stream (`seekable() == False` or missing `seek()`/`tell()`) is attached, retries are skipped automatically to prevent sending truncated or corrupted multipart bodies.

### 4. Webhook Verification & `MockMailjetClient` Parity

- **One-Step Webhook Payload Helpers (`mailjet_rest.webhooks`):**
  `verify_webhook_payload(payload, webhook_secret, headers=headers) -> bool` enforces HMAC-SHA256 verification, replay-window bounds, and `MAX_WEBHOOK_PAYLOAD_BYTES` (raising `WebhookVerificationError` on invalid/oversized payloads), while `parse_webhook_event()` and `parse_webhook_batch()` return typed `WebhookEvent` instances:
  ```python
  from mailjet_rest import (
      MAX_WEBHOOK_PAYLOAD_BYTES,
      WebhookEvent,
      WebhookVerificationError,
      parse_webhook_batch,
      parse_webhook_event,
      verify_webhook_payload,
  )

  if verify_webhook_payload(raw_body, signing_secret, headers=request_headers):
      events: list[WebhookEvent] = parse_webhook_batch(raw_body)
  ```
- **Enhanced `MockMailjetClient` (`mailjet_rest.testing`):**
  Supports `queue_response()`, `set_route_response()`, `sent_requests`, `calls_for()`, `last_request()`, `assert_called_once()`, `reset()`, constructor parity (`user_agent`, `trust_env`, `warn_unclosed`, `ssl_context`), and both sync and async `.stream()` pagination.
