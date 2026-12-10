"""Local ECDSA P-384 (secp384r1) TLS loopback handshake tests for sync and async clients."""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import json
import ssl
import threading
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from mailjet_rest import AsyncClient, Client
from mailjet_rest._httpx_compat import HAS_HTTPX2
from mailjet_rest.utils.transport_security import create_tls_context


def _generate_p384_cert_bundle(tmp_path: Path) -> tuple[Path, Path]:
    """Generate a self-signed ECDSA P-384 (secp384r1) certificate and key for localhost."""
    key = ec.generate_private_key(ec.SECP384R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA384())
    )
    cert_path = tmp_path / "p384_cert.pem"
    key_path = tmp_path / "p384_key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@pytest.fixture
def p384_loopback_server(tmp_path: Path) -> Generator[tuple[str, Path, list[dict[str, Any]]], None, None]:
    """Start a local HTTPS server using an ECDSA P-384 certificate."""
    cert_path, key_path = _generate_p384_cert_bundle(tmp_path)
    recorded: list[dict[str, Any]] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

        def do_GET(self) -> None:
            tls_version = self.connection.version() if hasattr(self.connection, "version") else None
            recorded.append(
                {
                    "path": self.path,
                    "user_agent": self.headers.get("User-Agent"),
                    "tls_version": tls_version,
                }
            )
            body = json.dumps({"Data": [{"Email": "p384@example.com"}], "Count": 1}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    if hasattr(srv_ctx, "set_ecdh_curve"):
        srv_ctx.set_ecdh_curve("secp384r1")
    server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        yield f"https://localhost:{port}/", cert_path, recorded
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_sync_p384_loopback_tls_handshake_and_user_agent(
    p384_loopback_server: tuple[str, Path, list[dict[str, Any]]],
) -> None:
    """Sync Client completes ECDSA P-384 TLS loopback handshake with custom ssl_context and user_agent."""
    base_url, cert_path, recorded = p384_loopback_server
    tls_ctx = create_tls_context(ca_bundle=cert_path)
    with Client(
        auth=("pub", "priv"),
        api_url=base_url,
        ssl_context=tls_ctx,
        user_agent="p384-sync-test/1.0",
    ) as client:
        resp = client.contact.get()
        assert resp.status_code == 200
        assert resp.json()["Count"] == 1

    assert len(recorded) == 1
    assert recorded[0]["tls_version"] in ("TLSv1.2", "TLSv1.3")
    assert str(recorded[0]["user_agent"]).startswith("p384-sync-test/1.0 mailjet-apiv3-python/")


@pytest.mark.skipif(not HAS_HTTPX2, reason="httpx2 is not installed")
def test_async_p384_loopback_tls_handshake_and_user_agent(
    p384_loopback_server: tuple[str, Path, list[dict[str, Any]]],
) -> None:
    """AsyncClient completes ECDSA P-384 TLS loopback handshake with custom ssl_context and user_agent."""
    base_url, cert_path, recorded = p384_loopback_server
    tls_ctx = create_tls_context(ca_bundle=cert_path)

    async def _run() -> None:
        async with AsyncClient(
            auth=("pub", "priv"),
            api_url=base_url,
            ssl_context=tls_ctx,
            user_agent="p384-async-test/1.0",
        ) as aclient:
            resp = await aclient.contact.get()
            assert resp.status_code == 200
            assert resp.json()["Count"] == 1

    asyncio.run(_run())
    assert len(recorded) == 1
    assert recorded[0]["tls_version"] in ("TLSv1.2", "TLSv1.3")
    assert str(recorded[0]["user_agent"]).startswith("p384-async-test/1.0 mailjet-apiv3-python/")
