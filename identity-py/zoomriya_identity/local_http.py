"""Services on the same machine, reached over Unix sockets.

On the box no service has a TCP port of its own. Each one listens on a socket
file, and the gateway and the other services reach it there. A socket file has
an owner and a mode, so only the accounts that are meant to open it can (a
port on 127.0.0.1 is open to every program on the machine). A service's
address names its socket and the path under it:

    unix:id.sock:/id/api/v1                   in the sockets folder
    unix:/run/zoomriya/id.sock:/id/api/v1     a socket anywhere

A bare name is in the sockets folder: ``$ZOOMRIYA_SOCKETS``, or /run/zoomriya
when that is not set (the dev scripts set a folder of their own). A path is
added to an address as to a URL (``f"{address}/auth/me"``). ``http://`` and
``https://`` addresses still work, for tests and for a service on another
machine.

Only the standard library, so it works the same in every app and offline.
"""

from __future__ import annotations

import functools
import http.client
import ipaddress
import os
import socket
import urllib.parse
import urllib.request
from typing import Any

#: The folder bare socket names are in, and the variable that changes it.
SOCKETS_ENV = "ZOOMRIYA_SOCKETS"
DEFAULT_SOCKETS = "/run/zoomriya"

_SCHEME = "unix:"


def sockets_dir() -> str:
    """The folder a bare socket name is in."""
    return os.environ.get(SOCKETS_ENV) or DEFAULT_SOCKETS


def socket_path(name: str) -> str:
    """A socket's file: ``name`` itself if it is a path, else in :func:`sockets_dir`."""
    return name if name.startswith("/") else os.path.join(sockets_dir(), name)


def split(address: str) -> tuple[str, str] | None:
    """The socket file and the HTTP path of a ``unix:`` address; None for any other.

    ``unix:id.sock:/id/api/v1/auth/me`` is ``("/run/zoomriya/id.sock",
    "/id/api/v1/auth/me")``; with no path, the path is ``/``. Raises
    ValueError for a ``unix:`` address that names no socket or whose path does
    not start with ``/``.
    """
    if not address.startswith(_SCHEME):
        return None
    name, _, path = address[len(_SCHEME) :].partition(":")
    if not name:
        raise ValueError(f"No socket in {address!r}")
    path = path or "/"
    if not path.startswith("/"):
        raise ValueError(f"The path in {address!r} must start with /")
    return socket_path(name), path


def on_this_machine(address: str) -> bool:
    """True for a socket address, or an http(s) one on loopback (127.0.0.0/8, ::1, localhost).

    What the apps check before they send a member's words or files anywhere:
    those never leave the box.
    """
    try:
        if split(address) is not None:
            return True
    except ValueError:
        return False
    parsed = urllib.parse.urlsplit(address)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        return False


class UnixHTTPConnection(http.client.HTTPConnection):
    """An HTTP connection over a Unix socket (the Host header says ``localhost``)."""

    def __init__(
        self,
        path: str,
        host: str = "localhost",
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,  # noqa: SLF001 - http.client's own default
        **_ignored: Any,
    ) -> None:
        super().__init__(host, timeout=timeout)
        self.socket_file = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:  # noqa: SLF001
            sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_file)
        except OSError:
            sock.close()
            raise
        self.sock = sock


class _UnixHandler(urllib.request.HTTPHandler):
    def __init__(self, path: str) -> None:
        super().__init__()
        self._connection = functools.partial(UnixHTTPConnection, path)

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(self._connection, req)


def urlopen(
    request: urllib.request.Request | str,
    data: bytes | None = None,
    timeout: float | None = None,
) -> http.client.HTTPResponse:
    """``urllib.request.urlopen`` that also opens ``unix:`` addresses.

    The same answers and errors (``HTTPError`` for an error status,
    ``URLError`` when nothing listens there). Proxies from the environment are
    never used for a socket.
    """
    url = request.full_url if isinstance(request, urllib.request.Request) else request
    where = split(url)
    if where is None:
        # Only what the caller gave, as a plain urlopen call would pass it.
        given: dict[str, Any] = {}
        if data is not None:
            given["data"] = data
        if timeout is not None:
            given["timeout"] = timeout
        return urllib.request.urlopen(request, **given)  # noqa: S310 - the caller's URL
    path, http_path = where
    local = "http://localhost" + http_path
    if isinstance(request, urllib.request.Request):
        local_request = urllib.request.Request(
            local,
            data=request.data,
            headers=dict(request.header_items()),
            method=request.get_method(),
        )
    else:
        local_request = urllib.request.Request(local)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _UnixHandler(path))
    if timeout is None:
        return opener.open(local_request, data=data)
    return opener.open(local_request, data=data, timeout=timeout)
