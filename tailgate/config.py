"""Configuration loading.

Settings come from config.toml (path overridable with TAILGATE_CONFIG).
The data directory comes from TAILGATE_DATA_DIR (default ./data).
Uses the stdlib tomllib parser (Python 3.11+), so no extra dependency.
"""

from __future__ import annotations

import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent

# The app only ever binds here. Not configurable on purpose: the only way in
# must be through `tailscale serve`, so nobody on the LAN can forge the
# Tailscale-User-* identity headers.
BIND_HOST = "127.0.0.1"


def _resolve(path_str: str) -> Path:
    p = Path(path_str).expanduser()
    return p if p.is_absolute() else (PROJECT_DIR / p)


@dataclass
class Config:
    port: int = 8710
    public_origins: list[str] = field(default_factory=list)
    log_requests: bool = False

    admin_login: str = ""
    allowlist_file: Path = PROJECT_DIR / "allowlist.txt"

    message_lifetime_seconds: int = 24 * 3600
    sweep_interval_seconds: int = 120
    vacuum_interval_seconds: int = 3600
    max_message_length: int = 2000
    rate_limit_count: int = 10
    rate_limit_window_seconds: float = 10.0
    history_limit: int = 300
    max_nickname_length: int = 32

    rules_version: int = 1
    rules_file: Path = PROJECT_DIR / "rules.md"

    data_dir: Path = PROJECT_DIR / "data"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "tailgate.db"

    @property
    def effective_sweep_seconds(self) -> int:
        # With a short test lifetime (e.g. 2 minutes) sweep more often so
        # expiry is visible promptly. Never more often than every 5s.
        return max(5, min(self.sweep_interval_seconds, self.message_lifetime_seconds // 4))


def load_config() -> Config:
    cfg_path = _resolve(os.environ.get("TAILGATE_CONFIG", "config.toml"))
    raw: dict = {}
    if cfg_path.exists():
        with cfg_path.open("rb") as f:
            raw = tomllib.load(f)
    else:
        print(f"[tailgate] WARNING: no config file at {cfg_path}; using defaults", file=sys.stderr)

    server = raw.get("server", {})
    access = raw.get("access", {})
    chat = raw.get("chat", {})
    rules = raw.get("rules", {})

    c = Config()
    c.port = int(server.get("port", c.port))
    origins = server.get("public_origin", [])
    if isinstance(origins, str):
        origins = [origins]
    c.public_origins = [o.strip().rstrip("/") for o in origins if o and o.strip()]
    if any(o == "*" for o in c.public_origins):
        raise SystemExit("[tailgate] public_origin must not be '*'")
    c.log_requests = bool(server.get("log_requests", c.log_requests))

    c.admin_login = str(access.get("admin_login", "")).strip().lower()
    c.allowlist_file = _resolve(str(access.get("allowlist_file", "allowlist.txt")))

    c.message_lifetime_seconds = int(float(chat.get("message_lifetime_minutes", 1440)) * 60)
    if c.message_lifetime_seconds < 60:
        raise SystemExit("[tailgate] message_lifetime_minutes must be at least 1")
    c.sweep_interval_seconds = int(chat.get("sweep_interval_seconds", c.sweep_interval_seconds))
    c.vacuum_interval_seconds = int(float(chat.get("vacuum_interval_minutes", 60)) * 60)
    c.max_message_length = int(chat.get("max_message_length", c.max_message_length))
    c.rate_limit_count = int(chat.get("rate_limit_count", c.rate_limit_count))
    c.rate_limit_window_seconds = float(chat.get("rate_limit_window_seconds", c.rate_limit_window_seconds))
    c.history_limit = int(chat.get("history_limit", c.history_limit))

    c.rules_version = int(rules.get("version", c.rules_version))
    c.rules_file = _resolve(str(rules.get("file", "rules.md")))

    c.data_dir = _resolve(os.environ.get("TAILGATE_DATA_DIR", "data"))
    return c
