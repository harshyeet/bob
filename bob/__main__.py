"""Start bob's web interface: `bob` or `python -m bob`."""
from __future__ import annotations

import argparse
import threading
import webbrowser

import uvicorn

from . import __version__
from .config import settings


def main() -> None:
    parser = argparse.ArgumentParser(prog="bob", description="Web vulnerability scanner for sites you own.")
    parser.add_argument("--port", type=int, default=settings.port, help=f"port to listen on (default {settings.port})")
    parser.add_argument("--no-browser", action="store_true", help="don't open a browser window")
    parser.add_argument("--version", action="version", version=f"bob {__version__}")
    args = parser.parse_args()

    from .web.app import create_app
    app = create_app(settings)
    url = f"http://127.0.0.1:{args.port}/"
    print(f"bob {__version__} running at {url}  (data in {settings.data_dir})")
    if not args.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    # Always loopback: the UI can start scans, so it must never be reachable from the network.
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning", server_header=False)


if __name__ == "__main__":
    main()
