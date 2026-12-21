# Security Policy

## Supported Versions

We currently provide security updates for the active major version of the Mailjet Python Wrapper.

| Version  | Supported          |
| -------- | ------------------ |
| 1.12.x   | :white_check_mark: |
| < 1.12.0 | :x:                |

# Vulnerability Disclosure

Please **do not** report security vulnerabilities through public GitHub issues.

If you believe you have found a potential security vulnerability in `mailjet-rest`, please open a [draft Security Advisory](https://github.com/mailjet/mailjet-apiv3-python/security/advisories/new) via GitHub. We will coordinate verification and next steps through that secure medium.

Please include the following details:

- A description of the vulnerability.
- Steps to reproduce the issue.
- Possible impact and proof-of-concept code.

If English is not your first language, please try to describe the problem and its impact to the best of your ability. For greater detail, please use your native language, and we will try our best to translate it using online services.

Please do not disclose this to anyone else. We will retrieve a CVE identifier if necessary and give you full credit under whatever name or alias you provide. We will only request an identifier when we have a fix and can publish it in a release.

We will respect your privacy and will only publicize your involvement if you grant us permission.

## Process

The maintainers handle vulnerability disclosures according to the following workflow and target response windows.

### Timeline

- **Initial Response:** When you report an issue, one of the project members will respond to you within **3 business days** at the outside.
- **Triage & Severity Decision:** Within **7 business days**.
- **Fix & Coordinated Disclosure:** Our goal is to have a fix for any vulnerability released within **two weeks** of initial disclosure, and fully coordinated within a standard 90-day embargo window (shorter for active exploitation).

Throughout the fix process, we will keep you up to speed with progress and notify you once a candidate patch is ready for verification.

On release day, we will push the patch to our public repository, publish a GitHub Security Advisory (GHSA), obtain a CVE identifier, and issue an updated release on PyPI. We will explicitly mention which commits contain the fix to make downstream patching straightforward.

## Transport Security & Post-Quantum Cryptography (CNSA 2.0 / PQC)

In alignment with CNSA 2.0 and post-quantum TLS guidance, `mailjet-rest` hardens outbound TLS connections in `mailjet_rest.utils.transport_security` / `mailjet_rest.utils.guardrails` (`SecurityGuard.create_tls_context`, `SecureHTTPAdapter`, `Client`, and `AsyncClient`):

- **Minimum TLS 1.2 & Hardened Defaults:** Enforces `ssl.TLSVersion.TLSv1_2` minimum protocol version, `CERT_REQUIRED`, `check_hostname = True`, `OP_NO_COMPRESSION`, and `ssl.create_default_context()` hardened cipher defaults.
- **Key-Exchange Group Prioritization:** When supported by the underlying Python/OpenSSL build (`SSLContext.get_groups()` / `SSLContext.set_groups()`), `PREFERRED_TLS_GROUPS_DEFAULT` prioritizes post-quantum ML-KEM hybrids and 384-bit+ curves (`SecP384r1MLKEM1024`, `X25519MLKEM768`, `X448MLKEM1024`, `SecP256r1MLKEM768`, `secp384r1`, `secp521r1`, `X448`, `X25519`, `prime256v1`). Older OpenSSL builds—including Python 3.15 linked against OpenSSL `< 3.5`, where `SSLContext.get_groups()` raises `NotImplementedError` ([What's New in Python 3.15 — ssl](https://docs.python.org/3/whatsnew/3.15.html#ssl))—gracefully fall back to the TLS backend's default groups without calling single-curve `set_ecdh_curve`.
- **OpenSSL Runtime Lifecycle Note:** `OpenSSL 3.0.13` shipped upstream on 30 January 2024 ([OpenSSL 3.0 Series Release Notes](https://openssl-library.org/news/openssl-3.0-notes/)), and upstream **OpenSSL 3.0 LTS** reached End-of-Life on **7 September 2026** ([OpenSSL Release Strategy](https://openssl-library.org/roadmap/)). While `mailjet-rest` remains compatible with distro-maintained OpenSSL `< 3.5` builds, we recommend linking Python 3.15+ against **OpenSSL 3.5+ LTS** for active upstream OpenSSL support, `SSLContext.get_groups()` introspection, and hybrid post-quantum key exchange.
- **Strict PQC / P-384 Mode:** Set `MAILJET_TLS_STRICT_PQC=1` or pass `allow_256bit_ecc=False` to `SecurityGuard.create_tls_context(allow_256bit_ecc=False)` to use `PREFERRED_TLS_GROUPS_STRICT`, omitting standalone 256-bit classical curves (`SecP256r1MLKEM768`, `X25519`, `prime256v1`).
- **Custom `ssl_context` & Verification Enforcement:** Both `Client(..., ssl_context=...)` and `AsyncClient(..., ssl_context=...)` accept a validated stdlib `ssl.SSLContext` (`CERT_NONE` and `check_hostname=False` are rejected under CWE-295). `build_httpx2_transport()` fails closed with `ValueError` if `ssl_context` is combined with `cert` (and falls back to `get_secure_ssl_context(ca_bundle)` when a per-call `ca_bundle` is supplied without `cert`), and `AsyncClient._execute_request()` enforces the closed-client `RuntimeError` guard even for `isolated=True` requests. `SecurityGuard.resolve_tls_verify()` strictly rejects `verify=False` and `verify=None`, and `SecureHTTPAdapter.cert_verify()` clears `conn.ca_certs` / `conn.ca_cert_dir` while isolating mismatched per-call CA contexts via `_build_tls_context()` so `urllib3` never mutates the adapter's cached `SSLContext` trust store.
- **Webhook Verification Unaffected:** Mailjet webhook signature verification (`mailjet_rest.webhooks.verify_webhook_signature` and `mailjet_rest.webhooks.verify_webhook_payload`) uses symmetric HMAC-SHA256, which retains 128-bit+ quantum resistance against Grover's algorithm and is unaffected by ECC/asymmetric key-exchange deprecation.
- **Optional `orjson` Runtime Quarantine (`CERT VU#691395`):** Because `orjson <= 3.13.0` is affected by `CERT VU#691395` (`PYSEC-2026-4403..4406`), `mailjet-rest[speedups]` is temporarily empty, `mailjet_rest._json` enforces `MIN_SAFE_ORJSON_VERSION = (3, 13, 1)` at import time and rejects both `orjson <= 3.13.0` and pre-release builds (automatically quarantining them with `HAS_ORJSON = False` to Python's standard library `json` module), and `conda.recipe/meta.yaml` constrains `orjson >=3.13.1`.
- **Machine-Readable OpenVEX v0.2.0 Advisory & SBOM Validation:** Vulnerability exploitability status (including the `CERT VU#691395` `orjson` quarantine watch) is published in `security/mailjet-rest.openvex.json` (OpenVEX v0.2.0) and validated against `pyproject.toml`, `mailjet_rest._json`, and CycloneDX 1.5 release SBOMs via `python scripts/stamp_sbom.py --check-vex security/mailjet-rest.openvex.json` (standalone) and `--vex security/mailjet-rest.openvex.json` (with `--sbom`).
