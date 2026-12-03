"""TLS pieces: observe the key a host presents, and an httpx transport pinned to one key.

The pin is checked right after the TLS handshake, inside the connection itself, so no
request byte is written on a connection to any other key.
"""

from __future__ import annotations

import asyncio
import hashlib
import ssl
from typing import Any, AsyncIterator

import httpcore
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .errors import TeeError

__all__ = ["PIN_MISMATCH", "PinnedTransport", "TlsPinMismatch", "pinned_client", "spki_sha256_of_cert", "tls_spki"]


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


class _PinMismatch(httpcore.ConnectError):
    """Raised inside the connection, right after the handshake, before any request byte."""


class TlsPinMismatch(httpx.ConnectError):
    """The server's key is not the one bound in the gateway's attestation. Its message says
    ``TLS_PIN_MISMATCH``; ``AttestedClient`` reports it as a non-retryable ``network_error``."""


PIN_MISMATCH = "TLS_PIN_MISMATCH"


class _PinnedStream(httpcore.AsyncNetworkStream):
    def __init__(self, inner: httpcore.AsyncNetworkStream, spki: str) -> None:
        self._inner = inner
        self._spki = spki

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        raise httpcore.ReadError("a pinned connection does not read before its TLS handshake")

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        # Nothing is ever written in plaintext on a pinned connection.
        raise httpcore.WriteError("a pinned connection does not write before its TLS handshake")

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
            raise _PinMismatch(f"{PIN_MISMATCH}: the key is not the one bound in the gateway's attestation")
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
    """Plain TCP from a fixed backend: no inherited dial hooks, proxies or environment."""

    def __init__(self, spki: str) -> None:
        self._inner = httpcore.AnyIOBackend()
        self._spki = spki

    async def connect_tcp(
        self, host: str, port: int, timeout: float | None = None, local_address: str | None = None, socket_options: Any = None
    ) -> httpcore.AsyncNetworkStream:
        return _PinnedStream(await self._inner.connect_tcp(host, port, timeout, local_address, socket_options), self._spki)

    async def connect_unix_socket(self, path: str, timeout: float | None = None, socket_options: Any = None) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("unix sockets cannot be pinned")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


_EXCEPTIONS: tuple[tuple[type[Exception], type[httpx.TransportError]], ...] = (
    (httpcore.ConnectTimeout, httpx.ConnectTimeout),
    (httpcore.ReadTimeout, httpx.ReadTimeout),
    (httpcore.WriteTimeout, httpx.WriteTimeout),
    (httpcore.PoolTimeout, httpx.PoolTimeout),
    (httpcore.TimeoutException, httpx.TimeoutException),
    (httpcore.ConnectError, httpx.ConnectError),
    (httpcore.ReadError, httpx.ReadError),
    (httpcore.WriteError, httpx.WriteError),
    (httpcore.RemoteProtocolError, httpx.RemoteProtocolError),
    (httpcore.LocalProtocolError, httpx.LocalProtocolError),
    (httpcore.UnsupportedProtocol, httpx.UnsupportedProtocol),
    (httpcore.NetworkError, httpx.NetworkError),
    (httpcore.ProtocolError, httpx.ProtocolError),
)


def _mapped(error: Exception, request: httpx.Request | None) -> httpx.TransportError:
    if isinstance(error, _PinMismatch):
        return TlsPinMismatch(str(error), request=request)
    for core, mapped in _EXCEPTIONS:
        if isinstance(error, core):
            return mapped(str(error), request=request)
    return httpx.TransportError(str(error), request=request)


class _Body(httpx.AsyncByteStream):
    def __init__(self, inner: Any, request: httpx.Request) -> None:
        self._inner = inner
        self._request = request

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            async for chunk in self._inner:
                yield chunk
        except httpcore.TimeoutException as error:
            raise _mapped(error, self._request) from error
        except (httpcore.NetworkError, httpcore.ProtocolError) as error:
            raise _mapped(error, self._request) from error

    async def aclose(self) -> None:
        if hasattr(self._inner, "aclose"):
            await self._inner.aclose()


class PinnedTransport(httpx.AsyncBaseTransport):
    """An httpx transport whose TLS handshakes only complete with the given SPKI sha256.

    Built from fixed settings: its own httpcore pool and network backend (HTTP/1.1, no
    proxies, no environment, no retries). Normal certificate and hostname verification stay on
    as well. Plain ``http`` is refused; it never follows redirects (a transport cannot).
    """

    def __init__(self, spki_sha256: str, *, ssl_context: ssl.SSLContext | None = None) -> None:
        self.spki_sha256 = spki_sha256.lower()
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context if ssl_context is not None else ssl.create_default_context(),
            http1=True,
            http2=False,
            retries=0,
            network_backend=_PinnedBackend(self.spki_sha256),
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https":
            raise httpx.UnsupportedProtocol("a pinned transport only speaks https", request=request)
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(scheme=request.url.raw_scheme, host=request.url.raw_host, port=request.url.port, target=request.url.raw_path),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        try:
            response = await self._pool.handle_async_request(core_request)
        except Exception as error:
            if isinstance(error, (httpcore.TimeoutException, httpcore.NetworkError, httpcore.ProtocolError, httpcore.UnsupportedProtocol)):
                raise _mapped(error, request) from error
            raise
        return httpx.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_Body(response.stream, request),
            extensions=response.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


def pinned_client(spki_sha256: str, timeout: float = 300.0, *, ssl_context: ssl.SSLContext | None = None) -> httpx.AsyncClient:
    """An ``httpx.AsyncClient`` that only talks to a server presenting this key. It ignores
    proxy and certificate environment variables and never follows redirects."""
    return httpx.AsyncClient(
        transport=PinnedTransport(spki_sha256, ssl_context=ssl_context),
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
    )
