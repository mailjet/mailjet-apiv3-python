# Mailjet Python SDK: Performance & Architecture

This document outlines the architectural decisions made to ensure the Mailjet Python SDK remains blazingly fast and memory-efficient.

## Core Optimizations

### 1. High-Speed Static Routing (O(1) Registry)

The SDK utilizes a static, immutable routing registry (`ROUTE_MAP`).

- **O(1) Resolution:** Dynamic `__getattr__` and procedural `if/elif` URL construction chains have been entirely replaced. Endpoint resolution is now a direct dictionary hash lookup, effectively pushing routing speed to the theoretical limit of the Python interpreter.
- **Pre-computed Routing:** All URL path fragments are pre-computed and mapped during initialization, ensuring that the API call dispatcher performs zero dynamic string manipulation.
- *Optimization Note:* Dictionary hashing shifts routing complexity from linear path matching to constant-time resolution, ensuring near-instantaneous endpoint discovery under heavy load.

### 2. Memory Density & Speed (`__slots__`)

We implemented `__slots__` across the core `Client`, `Config`, and `Endpoint` infrastructure classes.

- **RAM Footprint:** By removing the dynamic `__dict__`, we drastically reduced the memory allocation overhead of every instantiated client object.
- **Cycle-Free Lifecycle Guard:** Unclosed-client `ResourceWarning` diagnostics (`warn_unclosed=True`) use `weakref.finalize` instead of `__del__`, avoiding reference-cycle retention.
- **Attribute Access:** `__slots__` provides strictly faster attribute access than standard dictionary-backed classes.
- *Optimization Note:* Eliminating per-instance dynamic dictionaries prevents memory bloat during high-throughput concurrent client sessions and avoids random garbage collection pauses.

### 3. Allocation Avoidance, Optional `orjson` (`>= 3.13.1` Gate) & Cold-Boot Optimization

- **Zero-Allocation Headers:** We use `types.MappingProxyType` for global constants (`_JSON_HEADERS`, `_TEXT_HEADERS`, and `_CSV_HEADERS`). The SDK avoids creating brand-new dictionaries from scratch for every single API call, unpacking these immutable proxies directly.
- **Optional `orjson` Fast-Path (`mailjet-rest[speedups]` / `CERT VU#691395` Gate):** `mailjet_rest._json` accelerates JSON serialization/deserialization (`5.0x` faster `dumps`, `2.65x` faster `loads`) when a patched `orjson >= 3.13.1` release is installed. While `[speedups]` is temporarily suspended for `CERT VU#691395` (`PYSEC-2026-4403..4406` in `orjson <= 3.13.0`), `mailjet_rest._json` quarantines `orjson < 3.13.1` at import time (`HAS_ORJSON = False`) with transparent standard library `json` fallback.
- **Optimized Imports:** By replacing module-level regular expression compilation (`re.compile`) with native string methods, cold-boot initialization time has been optimized, making the SDK highly suitable for Serverless/Lambda environments.
- *Optimization Note:* Deferring redundant allocations and streaming constant proxies directly on the hot path keeps CPU caches warm and minimizes allocation footprints.

## The Benchmarks

Despite adding strict OWASP security guardrails (PEP 578 Audit Hooks, Path Traversal mitigations, URL quoting, and fluent schema validation), the architectural refactoring yielded massive performance gains across the board.

### v1.5.1 vs. v1.6.0 (Architecture Overhaul)

The initial refactor (v1.6.0) replaced heavy string-parsing with object caching. We deliberately traded a fractional increase in one-time startup cost (to load modern typing and dataclasses) for a massive, repeatable increase in runtime routing speed and request throughput.

| Metric                   | Legacy (v1.5.1) | Baseline (v1.6.0) | Delta              |
| :----------------------- | :-------------- | :---------------- | :----------------- |
| **Routing Speed (Mean)** | ~7.61 µs        | **~210.94 ns**    | **~36x Faster**    |
| **Request Cycle (Mean)** | ~271.67 µs      | **~256.78 µs**    | **~5.4% Faster**   |
| **Routing Ops/Sec**      | ~131 Kops/s     | **~4,740 Kops/s** | **Massive Boost**  |
| **Cold-Boot Init Time**  | **~0.099 s**    | ~0.176 s          | *+77ms (Expected)* |

### v1.6.0 vs. Current Refined (v1.7.0)

The subsequent refinement fully replaced the procedural caching layer with a static O(1) immutable dictionary (`ROUTE_MAP`) and stripped out regex from the import sequence. This completely recovered the cold-boot penalty while compounding the routing speed even further.

| Metric                   | Baseline (v1.6.0) | Refined (v1.7.0)  | Delta                    |
| :----------------------- | :---------------- | :---------------- | :----------------------- |
| **Routing Speed (Mean)** | ~210.94 ns        | **~138.73 ns**    | **~34.2% Faster**        |
| **Routing Speed (Min)**  | ~125.03 ns        | **~82.88 ns**     | **Sub-100ns execution**  |
| **Request Cycle (Mean)** | ~256.78 µs        | **~250.81 µs**    | **~2.3% Faster**         |
| **Routing Ops/Sec**      | ~4,740 Kops/s     | **~7,208 Kops/s** | **+2.4 Million Ops/sec** |
| **Cold-Boot Init Time**  | ~0.176 s          | **~0.126 s**      | **~50ms Faster (~28%)**  |

### v1.7.0 vs. Current Refined (v1.8.0)

The modern v1.8.0 release incorporates security hardening, input sanitization, and strict payload builders while slashing cold-boot latency even further through optimized module-level imports and streamlined execution paths.

| Metric                              | Baseline (v1.7.0) | Current Refined (v1.8.0) | Delta / Notes                     |
| :---------------------------------- | :---------------- | :----------------------- | :-------------------------------- |
| **Routing Speed (Mean)**            | ~101.12 ns        | ~122.91 ns               | **>8.1 Million Ops/sec**          |
| **Request Cycle (Mean)**            | ~170.62 µs        | ~176.21 µs               | **Stable (Includes OWASP Hooks)** |
| **Routing Ops/Sec**                 | ~9,889 Kops/s     | **~8,135 Kops/s**        | **High Throughput Maintained**    |
| **Cold-Boot Init Time**             | ~0.137 s          | **~0.088 s**             | **~35.8% Faster Startup**         |
| **Message Builder Validation**      | N/A               | **~1.15 µs**             | *New Fluent Schema Feature*       |
| **Idempotency Fingerprint Hashing** | N/A               | **~2.93 µs**             | *New Secure Payload Feature*      |

*Note: Benchmarks measure network-isolated internal overhead using mocked `responses`. Testing hardware: Darwin-CPython-3.12-64bit.*

### v1.8.0 vs. Current Refined (v1.9.0)

Version 1.9.0 introduces route deprecation advisories, dynamic stream parameter casting, and custom header forwarding without adding measurable latency to the request execution hot path.

| Metric                              | Baseline (v1.8.0) | Current Refined (v1.9.0) | Delta / Notes                         |
| :---------------------------------- | :---------------- | :----------------------- | :------------------------------------ |
| **Routing Speed (Mean)**            | ~87.15 ns         | **~87.25 ns**            | **Identical (>11.4 Million Ops/sec)** |
| **Routing Speed (Min)**             | ~76.25 ns         | **~76.25 ns**            | **Zero Latency Regression**           |
| **Routing Ops/Sec**                 | ~11,475 Kops/s    | **~11,461 Kops/s**       | **High Throughput Maintained**        |
| **Request Cycle (Mean)**            | ~177.46 µs        | **~180.98 µs**           | **Stable (\<2% Mock Delta)**          |
| **Cold-Boot Init Time**             | ~0.142 s          | **~0.102 s**             | **~28.2% Profiler Speedup**           |
| **Wall-Clock Startup Time**         | ~0.194 s          | **~0.152 s**             | **~21.3% Faster Startup**             |
| **Message Builder Validation**      | ~1.17 µs          | **~1.17 µs**             | **Stable**                            |
| **Idempotency Fingerprint Hashing** | ~2.98 µs          | **~2.99 µs**             | **Stable**                            |

*Note: Benchmarks measure network-isolated internal overhead using mocked `responses`. Testing hardware: Apple M4 Pro, Darwin-CPython-3.12-64bit.*

### v1.9.1 vs. v1.10.0 (Async Transport & Zero-Allocation Fast-Paths)

The post-`1.9.1` architecture (`Wave 3`–`Wave 6` + `MOD-03`/`MOD-06`) adds `AsyncClient`/`AsyncEndpoint` (`httpx2>=2.0.0`), `MockMailjetClient`/`verify_webhook_signature`, PEP 562 lazy top-level exports, `__slots__` across `33` classes (`53` classes scanned across `20` modules via `slotscheck`), lazy `asyncio`/`HTMLParser` loading, zero-allocation `scheme://authority/` SSRF prefix fast-paths, O(1) cached `__getattr__` route lookup before lazy `Endpoint` import, O(1) UTF-8 char-length bounds in `MessageBuilder`, and module-level `_deep_strip_volatile()` (eliminating `~185 KiB` cyclic-closure retention).

| Metric                                                   | Baseline (`v1.9.1`)           | Current (`wave-6-async-client`)  | Delta / Notes                                                       |
| :------------------------------------------------------- | :---------------------------- | :------------------------------- | :------------------------------------------------------------------ |
| **Cold-Boot Profiler (`test_boot.py`)**                  | `0.248 s` (`220,116` calls)   | **`0.181 s` (`207,131` calls)**  | **`-27.0%` profiler time, `-5.9%` calls**                           |
| **Cold-Boot Wall-Clock (`test_boot.py`)**                | `0.3383 s`                    | **`0.2503 s`**                   | **`-26.0%` faster subprocess boot**                                 |
| **Sync Client Init `httpx2` Imports**                    | `0`                           | **`0`**                          | PEP 562 lazy exports isolate async deps                             |
| **Client Instance `__dict__`**                           | Present (`48 B` + `__dict__`) | **Eliminated (`__slots__`)**     | Zero per-instance `__dict__` allocation                             |
| **Routing Speed (`test_client_routing_speed`)**          | `365.2 ns` (`2.74M ops/s`)    | **`298.4 ns` (`3.35M ops/s`)**   | **`-18.3%` faster** via O(1) pre-lock `_endpoint_cache` hit         |
| **Message Builder (`test_message_builder_performance`)** | `3.22 µs` (`310.1K ops/s`)    | **`6.57 µs` (`152.2K ops/s`)**   | Includes RFC 8058, fast-path CID & `102 KB` char-bound check        |
| **Idempotency Fingerprint Hashing**                      | `9.68 µs` (`103.3K ops/s`)    | `10.57 µs` (`94.6K ops/s`)       | Method/URL/SandboxMode scoped + cycle-free `_deep_strip_volatile()` |
| **Request Cycle (`test_request_cycle_performance`)**     | `461.9 µs` (`2,164.9 ops/s`)  | **`428.5 µs` (`2,334.0 ops/s`)** | **`-7.2%` faster** with per-call SSRF & header guardrails           |
| **Concurrent Sync Throughput**                           | `36.95 ms` (`27.06 ops/s`)    | **`33.09 ms` (`30.22 ops/s`)**   | **`+11.7%` faster** concurrent execution                            |

*Note: Head-to-head measurements on Linux CPython 3.15.2 via `tests/test_boot.py` and `pytest tests/test_perf.py --benchmark-only` (network-isolated mocked `responses`). Quality & security gates verified alongside benchmarks: `99.38%` branch coverage (`>= 93%` gate), `30` Atheris fuzzers (`21.39M` units / `2,716`-entry `fuzzer.dict`), and `87.3%` `mutmut` mutation score (`2,346/2,688`).*

### v1.10.0 vs. Current Refined (v1.11.0)

Version `1.11.0` adds Python `3.11+` (`3.11`–`3.15` + free-threaded `3.14t`), CNSA 2.0 / PQC TLS group prioritization, `user_agent` prefixing, `ssl_context` injection, cycle-free `weakref.finalize` diagnostics, seekable stream-rewind retries, `mailjet_rest._json` (`orjson >= 3.13.1` runtime gate quarantining `orjson <= 3.13.0` for `CERT VU#691395` + stdlib fallback), `verify_webhook_payload` / `parse_webhook_batch`, and expanded `MockMailjetClient` helpers (`57` classes scanned across `22` modules via `slotscheck`, `0` `httpx2` imports on sync init):

| Metric                                                          | Baseline (`v1.10.0`)                 | Current Refined (`v1.11.0`)            | Delta / Notes                                    |
| :-------------------------------------------------------------- | :----------------------------------- | :------------------------------------- | :----------------------------------------------- |
| **Cold-Boot Profiler (`test_boot.py`)**                         | `0.2471 s` (`175,237` calls)         | `0.2624 s` (`175,990` calls)           | `+6.18%` (`+15.3 ms`), `+0.43%` calls            |
| **Cold-Boot Wall-Clock (`test_boot.py`)**                       | `0.2631 s`                           | `0.2837 s`                             | `+7.83%` (`+20.6 ms`)                            |
| **Sync Client Init `httpx2` Imports**                           | `0`                                  | **`0`**                                | PEP 562 lazy exports isolate `[async]`           |
| **Routing Speed (`test_client_routing_speed`)**                 | `475.9 ns` mean (`400.0 ns` med)     | **`345.5 ns` mean (`300.0 ns` med)**   | **`-27.4%` mean (`-25.0%` median)**              |
| **Request Cycle (`test_request_cycle_performance`)**            | `467.47 µs` mean (`413.79 µs` med)   | **`410.31 µs` mean (`381.62 µs` med)** | **`-12.2%` mean (`-7.8%` median)**               |
| **Message Builder (`test_message_builder_performance`)**        | `6,565.0 ns` mean (`6,100.0 ns` med) | `6,763.5 ns` mean (`6,200.0 ns` med)   | `+3.0%` mean (`+1.6%` median)                    |
| **Idempotency Fingerprint Hashing**                             | `9,539.7 ns` mean (`8,200.0 ns` med) | `10,173.2 ns` mean (`9,200.0 ns` med)  | `+6.6%` mean (`+12.2%` median)                   |
| **Concurrent Sync Throughput (50-req batch)**                   | `35.12 ms` mean (`33.00 ms` med)     | `35.29 ms` mean (`34.49 ms` med)       | `+0.5%` mean (`+4.5%` median)                    |
| **`_json.dumps` (`orjson >= 3.13.1` vs `stdlib json`)**         | `9.24 µs` (stdlib)                   | **`1.85 µs` (`orjson >= 3.13.1`)**     | **`-80.0%` (`5.0x` faster; `<= 3.13.0` gated)**  |
| **`_json.loads` (`orjson >= 3.13.1` vs `stdlib json`)**         | `6.49 µs` (stdlib)                   | **`2.45 µs` (`orjson >= 3.13.1`)**     | **`-62.2%` (`2.65x` faster; `<= 3.13.0` gated)** |
| **`verify_webhook_payload` + `parse_webhook_batch` (10-event)** | N/A                                  | **`47.82 µs`**                         | HMAC-SHA256 + event batch                        |
| **`MockMailjetClient` Queued Dispatch**                         | N/A                                  | **`14.56 µs`**                         | Zero-network `queue_response` + `send.create`    |

*Note: Head-to-head measurements on Linux `x86_64` (`CPython 3.14.4`) via `tests/test_boot.py` and `pytest tests/test_perf.py --benchmark-only` (network-isolated mocked `responses`). Quality & security gates verified alongside benchmarks: `98.68%` total branch/statement coverage (`>= 93%` gate), `114/114` OpenAPI paths (`177` operations), `3,817`-entry `fuzzer.dict`, and `87.98%` `mutmut` kill rate.*

______________________________________________________________________

## Profiling the Codebase

To ensure no performance regressions are introduced during development, run the following commands:

**To profile Cold-Boot initialization (useful for Serverless/Lambda environments):**

```bash
python tests/test_boot.py
```

**To benchmark the routing and throughput performance:**

```bash
./manage.sh perf_bench --benchmark-compare
```
