"""Services reached over Unix sockets (zoomriya_identity.local_http)."""

from __future__ import annotations

import json
import os
import socketserver
import tempfile
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler

import pytest

from zoomriya_identity import local_http


class _Handler(BaseHTTPRequestHandler):
    def _answer(self) -> None:
        if self.path.startswith("/missing"):
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = json.dumps(
            {
                "method": self.command,
                "path": self.path,
                "auth": self.headers.get("Authorization"),
                "body": self.rfile.read(length).decode() if length else None,
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _answer
    do_POST = _answer

    def log_message(self, *_args: object) -> None:
        pass


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self):  # noqa: ANN201 - BaseHTTPRequestHandler wants an address pair
        request, _ = super().get_request()
        return request, ("local", 0)


@pytest.fixture
def sockets(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    """A sockets folder with a service answering on app.sock."""
    with tempfile.TemporaryDirectory() as folder:
        monkeypatch.setenv(local_http.SOCKETS_ENV, folder)
        server = _Server(os.path.join(folder, "app.sock"), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield folder
        finally:
            server.shutdown()
            server.server_close()


def test_split_names_the_socket_and_the_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(local_http.SOCKETS_ENV, raising=False)
    assert local_http.split("unix:id.sock:/id/api/v1/auth/me") == (
        "/run/zoomriya/id.sock",
        "/id/api/v1/auth/me",
    )
    assert local_http.split("unix:/elsewhere/x.sock:/a?b=1") == ("/elsewhere/x.sock", "/a?b=1")
    assert local_http.split("unix:id.sock") == ("/run/zoomriya/id.sock", "/")
    assert local_http.split("http://127.0.0.1:8050/id") is None


def test_the_sockets_folder_can_be_changed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(local_http.SOCKETS_ENV, "/tmp/dev-sockets")
    assert local_http.split("unix:id.sock:/id")[0] == "/tmp/dev-sockets/id.sock"


@pytest.mark.parametrize("address", ["unix:", "unix::/id", "unix:id.sock:id"])
def test_split_refuses_a_broken_address(address: str) -> None:
    with pytest.raises(ValueError):
        local_http.split(address)


@pytest.mark.parametrize(
    ("address", "local"),
    [
        ("unix:model.sock:/myira/api/v1", True),
        ("http://127.0.0.1:8070/myira/api/v1", True),
        ("http://localhost:8070/", True),
        ("http://[::1]:8070/", True),
        ("https://example.com/myira", False),
        ("http://10.0.0.5:8070/", False),
        ("ftp://127.0.0.1/", False),
        ("unix:", False),
    ],
)
def test_on_this_machine(address: str, local: bool) -> None:
    assert local_http.on_this_machine(address) is local


def test_get_over_the_socket(sockets: str) -> None:
    with local_http.urlopen("unix:app.sock:/vault/api/v1/health?x=1", timeout=5) as response:
        answer = json.load(response)
    assert answer["method"] == "GET"
    assert answer["path"] == "/vault/api/v1/health?x=1"


def test_a_request_keeps_its_method_headers_and_body(sockets: str) -> None:
    request = urllib.request.Request(
        "unix:app.sock:/myira/api/v1/complete",
        data=b'{"q": 1}',
        headers={"Authorization": "Bearer t", "Content-Type": "application/json"},
        method="POST",
    )
    with local_http.urlopen(request, timeout=5) as response:
        answer = json.load(response)
    assert answer == {
        "method": "POST",
        "path": "/myira/api/v1/complete",
        "auth": "Bearer t",
        "body": '{"q": 1}',
    }


def test_an_error_status_is_an_http_error(sockets: str) -> None:
    with pytest.raises(urllib.error.HTTPError) as caught:
        local_http.urlopen("unix:app.sock:/missing", timeout=5)
    assert caught.value.code == 404


def test_no_one_listening_is_a_url_error(sockets: str) -> None:
    with pytest.raises(urllib.error.URLError):
        local_http.urlopen("unix:nothing.sock:/", timeout=5)


def test_proxies_are_never_used_for_a_socket(sockets: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    with local_http.urlopen("unix:app.sock:/x", timeout=5) as response:
        assert json.load(response)["path"] == "/x"
