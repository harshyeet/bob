"""Runtime settings, read from the environment with safe defaults."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__


def _data_dir() -> Path:
    if env := os.environ.get("BOB_DATA_DIR"):
        return Path(env)
    base = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share"
    return Path(base) / "bob"


@dataclass
class Settings:
    data_dir: Path = field(default_factory=_data_dir)
    host: str = "127.0.0.1"
    port: int = int(os.environ.get("BOB_PORT", "8080"))
    user_agent: str = f"bob-scanner/{__version__} (authorized security testing)"
    # Scanning limits. These keep a scan polite on a production site.
    requests_per_second: float = 8.0
    max_requests_per_second: float = 20.0   # upper bound a user can choose in the UI
    concurrency: int = 4
    max_requests: int = 3000
    max_pages: int = 150
    max_depth: int = 4
    timeout: float = 15.0
    max_body: int = 512 * 1024
    # Hosts that may be scanned without DNS verification (local test labs).
    local_hosts: tuple[str, ...] = ("localhost", "127.0.0.1", "::1")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "bob.sqlite3"


settings = Settings()
