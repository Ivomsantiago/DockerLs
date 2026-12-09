"""Validate redirect URLs and connect only to DNS addresses approved by policy."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

import httpcore
import httpx

from dockerls.domain.value_objects.network_policy import NetworkDecision
from dockerls.infrastructure.network.host_guard import HostGuard, _resolve

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Iterable


class BlockedRequestError(httpx.HTTPError):
    def __init__(self, url: httpx.URL, reason: str):
        self.url = url
        self.reason = reason
        super().__init__(reason)


def _authority(host: str, port: int | None) -> str:
    if port is None:
        return host
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _guard_request(guard: HostGuard, request: httpx.Request) -> None:
    validate_url(request.url, https_only=False)
    host = _authority(request.url.host, request.url.port)
    decision = guard.decide(host)
    if decision not in (NetworkDecision.ALLOWED, NetworkDecision.ALLOWED_BY_ALLOWLIST):
        raise BlockedRequestError(request.url, guard.policy.explain(host, decision))


class _PinnedBackend(httpcore.AnyIOBackend):
    def __init__(self, guard: HostGuard):
        self._guard = guard

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        # The pool retains the original origin for HTTP Host and TLS SNI.
        # Only this socket-opening call receives the vetted numeric address.
        authority = _authority(host, port)
        try:
            async with asyncio.timeout(timeout):
                addresses = await asyncio.to_thread(_resolve, host)
                policy = self._guard.policy
                if not policy.is_allowlisted(authority):
                    decision = policy.decide_addresses(addresses)
                    if decision != NetworkDecision.ALLOWED:
                        raise httpcore.ConnectError(policy.explain(authority, decision))
                last_error: Exception | None = None
                for address in dict.fromkeys(addresses):
                    try:
                        return await super().connect_tcp(
                            str(address),
                            port,
                            local_address=local_address,
                            socket_options=socket_options,
                        )
                    except (httpcore.ConnectError, httpcore.ConnectTimeout) as e:
                        last_error = e
                raise httpcore.ConnectError(
                    f"No reachable vetted address for {authority}"
                ) from last_error
        except TimeoutError as e:
            raise httpcore.ConnectTimeout(f"Connection timed out for {authority}") from e


def guarded_async_client(
    guard: HostGuard | None, *, https_only: bool = False, **kwargs: Any
) -> httpx.AsyncClient:
    guard = guard or HostGuard()
    hooks = dict(kwargs.pop("event_hooks", None) or {})
    transport = kwargs.pop("transport", None)
    injected_transport = transport is not None

    async def validate(request: httpx.Request) -> None:
        validate_url(request.url, https_only=https_only)
        if injected_transport:
            await asyncio.to_thread(_guard_request, guard, request)

    hooks["request"] = [*hooks.get("request", []), validate]
    if transport is None:
        # The pool is installed on HTTPX's adapter so HTTPX still maps HTTP
        # errors, cookies and response streams in the usual way.
        adapter = httpx.AsyncHTTPTransport(trust_env=False)
        adapter._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(trust_env=True),
            max_connections=100,
            max_keepalive_connections=20,
            network_backend=_PinnedBackend(guard),
        )
        transport = adapter
    return httpx.AsyncClient(event_hooks=hooks, transport=transport, trust_env=False, **kwargs)


def validate_url(url: httpx.URL, *, https_only: bool = True) -> None:
    schemes = {"https"} if https_only else {"http", "https"}
    if url.scheme not in schemes:
        raise BlockedRequestError(url, "Refusing an unsafe URL scheme")
    if not url.host or url.userinfo:
        raise BlockedRequestError(url, "Refusing an unsafe network URL")


def origin(url: httpx.URL) -> tuple[str, str, int | None]:
    return url.scheme, url.host, url.port


@asynccontextmanager
async def bounded_stream(
    client: httpx.AsyncClient,
    request: httpx.Request,
    *,
    redirect_allowed: Callable[[httpx.URL], bool] | None = None,
    sensitive: bool = False,
    total_timeout: float = 45,
) -> AsyncIterator[httpx.Response]:
    """Close redirect bodies unread and independently validate every hop."""
    async with asyncio.timeout(total_timeout):
        original = origin(request.url)
        for _ in range(6):
            validate_url(request.url)
            request.headers["accept-encoding"] = "identity"
            response = await client.send(request, stream=True, follow_redirects=False)
            try:
                next_request = response.next_request
                if next_request is None or sensitive:
                    yield response
                    return
                target = next_request.url
                if origin(target) != original and (
                    redirect_allowed is None or not redirect_allowed(target)
                ):
                    raise BlockedRequestError(target, "Redirect origin is not approved")
                request = next_request
            finally:
                await response.aclose()
        raise httpx.TooManyRedirects("Too many redirects")


class BodyTooLargeError(httpx.HTTPError):
    """The streamed response exceeded the operation's byte budget."""


async def read_bounded(response: httpx.Response, limit: int) -> bytes:
    if response.headers.get("content-encoding", "identity").lower() != "identity":
        raise BodyTooLargeError("Unexpected compressed HTTP response")
    length = response.headers.get("content-length", "")
    if (
        response.request.method != "HEAD"
        and length.isascii()
        and length.isdigit()
        and (len(length) > 20 or int(length) > limit)
    ):
        raise BodyTooLargeError(f"Response exceeds {limit} bytes")
    body = bytearray()
    async for block in response.aiter_bytes():
        if len(body) + len(block) > limit:
            raise BodyTooLargeError(f"Response exceeds {limit} bytes")
        body.extend(block)
    return bytes(body)


async def bounded_request(
    client: httpx.AsyncClient, request: httpx.Request, *, limit: int, sensitive: bool = False
) -> httpx.Response:
    try:
        async with bounded_stream(client, request, sensitive=sensitive) as response:
            content = await read_bounded(response, limit) if response.is_success else b""
            # Bytes have already been decompressed by HTTPX.
            headers = response.headers.copy()
            headers.pop("content-encoding", None)
            return httpx.Response(
                response.status_code, headers=headers, content=content, request=response.request
            )
    except TimeoutError as e:
        raise httpx.ReadTimeout("Response exceeded the total time budget", request=request) from e
