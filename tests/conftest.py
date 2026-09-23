import socket
import threading
import time

import pytest
import uvicorn

from lab.app import create_app


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Server(uvicorn.Server):
    def install_signal_handlers(self):
        pass


def _serve(app) -> tuple[str, _Server]:
    port = _free_port()
    server = _Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning",
                                          server_header=False))
    threading.Thread(target=server.run, daemon=True).start()
    deadline = time.time() + 10
    while not server.started:
        if time.time() > deadline:
            raise RuntimeError("lab server did not start")
        time.sleep(0.02)
    return f"http://127.0.0.1:{port}", server


@pytest.fixture(scope="session")
def vuln_lab():
    url, server = _serve(create_app(vulnerable=True))
    yield url
    server.should_exit = True


@pytest.fixture(scope="session")
def safe_lab():
    url, server = _serve(create_app(vulnerable=False))
    yield url
    server.should_exit = True
