"""TLS pieces: observe the key a host presents, and an httpx transport pinned to one key.

The pin is checked right after the TLS handshake, inside the connection itself, so no
request byte is written on a connection to any other key.
"""

from __future__ import annotations

import asyncio
import hashlib
import ssl
from typing import Any

import httpcore
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .errors import TeeError

__all__ = ["PinnedTransport", "TlsPinMismatch", "pinned_client", "spki_sha256_of_cert", "tls_spki"]


def spki_sha256_of_cert(der: bytes) -> str:
    """SHA-256 (hex) of a DER certificate's SubjectPublicKeyInfo."""
    certificate = x509.load_der_x509_certificate(der)
    spki = certificate.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).hexdigest()


async def tls_spki(host: str, port: int = 443, timeout: float = 15.0) -> str:
    """SHA-256 of the SPKI ``host`` presents on ``port`` (certificate chain and name verified)."""
    context = ssl.create_default_context()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=context, server_hostname=host), timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as error:
        raise TeeError("verifier_unavailable", f"{host}: {error!r}", retryable=True) from error
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
        if not der:
            raise TeeError("verifier_unavailable", f"no certificate from {host}", retryable=True)
        return spki_sha256_of_cert(der)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass


class TlsPinMismatch(httpcore.ConnectError):
    """The server's key is not the one bound in the gateway's attestation."""


class _PinnedStream(httpcore.AsyncNetworkStream):
    def __init__(self, inner: httpcore.AsyncNetworkStream, spki: str) -> None:
        self._inner = inner
        self._spki = spki

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return await self._inner.read(max_bytes, timeout)

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        await self._inner.write(buffer, timeout)

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def start_tls(
        self, ssl_context: ssl.SSLContext, server_hostname: str | None = None, timeout: float | None = None
    ) -> httpcore.AsyncNetworkStream:
        stream = await self._inner.start_tls(ssl_context, server_hostname, timeout)
        ssl_object = stream.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
        seen = spki_sha256_of_cert(der) if der else None
        if seen != self._spki:
            await stream.aclose()
            raise TlsPinMismatch("TLS_PIN_MISMATCH: the key is not the one bound in the gateway's attestation")
        return _Verified(stream)

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class _Verified(httpcore.AsyncNetworkStream):
    """A stream whose TLS key matched the pin."""

    def __init__(self, inner: httpcore.AsyncNetworkStream) -> None:
        self._inner = inner

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return await self._inner.read(max_bytes, timeout)

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        await self._inner.write(buffer, timeout)

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def start_tls(self, *args: Any, **kwargs: Any) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("nested TLS is not supported on a pinned connection")

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class _PinnedBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, spki: str) -> None:
        self._inner = httpcore.AnyIOBackend()
        self._spki = spki

    async def connect_tcp(self, host: str, port: int, timeout: float | None = None, local_address: str | None = None, socket_options: Any = None) -> httpcore.AsyncNetworkStream:
        return _PinnedStream(await self._inner.connect_tcp(host, port, timeout, local_address, socket_options), self._spki)

    async def connect_unix_socket(self, path: str, timeout: float | None = None, socket_options: Any = None) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("unix sockets cannot be pinned")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class PinnedTransport(httpx.AsyncHTTPTransport):
    """An httpx transport whose TLS handshakes only complete with the given SPKI sha256.

    Normal certificate and hostname verification stay on as well. Plain http is refused.
    """

    def __init__(self, spki_sha256: str) -> None:
        super().__init__(http2=False, trust_env=False)
        self.spki_sha256 = spki_sha256.lower()
        # httpx does not take a network backend, so its pool is replaced by an equivalent one that does.
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl.create_default_context(),
            http1=True,
            http2=False,
            network_backend=_PinnedBackend(self.spki_sha256),
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https":
            raise httpx.ConnectError("a pinned transport only speaks https", request=request)
        return await super().handle_async_request(request)


def pinned_client(spki_sha256: str, timeout: float = 300.0) -> httpx.AsyncClient:
    """An ``httpx.AsyncClient`` that only talks to a server presenting this key."""
    return httpx.AsyncClient(transport=PinnedTransport(spki_sha256), timeout=timeout, trust_env=False)
