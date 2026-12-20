"""Configuration loading.

Settings come from config.toml (path overridable with TAILGATE_CONFIG).
The data directory comes from TAILGATE_DATA_DIR (default ./data).
Uses the stdlib tomllib parser (Python 3.11+), so no extra dependency.
"""

from __future__ import annotations

import ipaddress
import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
MB = 1024 * 1024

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

    rules_version: int = 7
    rules_file: Path = PROJECT_DIR / "rules.md"

    data_dir: Path = PROJECT_DIR / "data"

    # Invite-only group chats: members per group, groups per person
    # (enforced on create, invite and accept).
    group_max_members: int = 50
    max_groups_per_user: int = 50

    # Home Screen app gate (client-side UX only, see static/js/gate.js).
    require_standalone: bool = True

    # Web push: the VAPID JWT "sub" claim (mailto: or https:). Apple rejects
    # pushes whose JWT lacks a valid one.
    push_subject: str = "mailto:admin@example.invalid"

    # 1:1 voice calls (Phase 10). Audio is relayed through coturn on fivepi's
    # Tailscale IP; calls are off unless both turn_host and turn_secret are set.
    # [calls] enabled: the server-side switch. Off by default: while it's
    # false no call can start and no TURN credentials are issued.
    calls_on: bool = False
    turn_host: str = ""
    turn_port: int = 3478
    turn_secret: str = ""

    # Orbit Bot (tools/orbit-bot): an admin-only test identity. Off unless
    # [bot] token_sha256 is set. Only the hash of the token lives here.
    bot_name: str = "Orbit Bot"
    bot_token_sha256: str = ""

    @property
    def bot_enabled(self) -> bool:
        return bool(self.bot_token_sha256 and self.admin_login)

    @property
    def calls_enabled(self) -> bool:
        return bool(self.calls_on and self.turn_host and self.turn_secret)

    # Uploads (files tab + stories). upload_dir_explicit means it came from
    # TAILGATE_UPLOAD_DIR or config: then it must already exist (so an
    # unmounted HDD never silently fills the SD card).
    upload_dir: Path = PROJECT_DIR / "data" / "uploads"
    upload_dir_explicit: bool = False
    max_file_bytes: int = 1024 * MB
    file_quota_bytes: int = 1536 * MB
    story_max_bytes: int = 300 * MB
    story_quota_bytes: int = 1024 * MB
    story_video_max_seconds: float = 15.0
    story_videos_per_day: int = 10
    min_free_disk_bytes: int = 2048 * MB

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
    uploads = raw.get("uploads", {})
    app_sec = raw.get("app", {})
    push_sec = raw.get("push", {})
    groups_sec = raw.get("groups", {})
    calls_sec = raw.get("calls", {})
    bot_sec = raw.get("bot", {}) or {}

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

    c.group_max_members = int(groups_sec.get("max_members", c.group_max_members))
    c.max_groups_per_user = int(groups_sec.get("max_groups_per_user", c.max_groups_per_user))
    if c.group_max_members < 2 or c.max_groups_per_user < 1:
        raise SystemExit("[tailgate] [groups] max_members must be at least 2 and max_groups_per_user at least 1")

    c.require_standalone = bool(app_sec.get("require_standalone", c.require_standalone))

    c.push_subject = str(push_sec.get("subject", c.push_subject)).strip()
    if not (c.push_subject.startswith("mailto:") and "@" in c.push_subject) and not c.push_subject.startswith("https://"):
        raise SystemExit("[tailgate] [push] subject must be a mailto: address or an https:// URL")

    enabled = calls_sec.get("enabled", False)
    if not isinstance(enabled, bool):
        raise SystemExit("[tailgate] [calls] enabled must be true or false")
    c.calls_on = enabled
    c.turn_host = str(calls_sec.get("turn_host", "")).strip()
    c.turn_port = int(calls_sec.get("turn_port", c.turn_port))
    c.turn_secret = str(calls_sec.get("turn_secret", "")).strip()
    if c.turn_host:
        # Only a Tailscale address (100.64.0.0/10): coturn must never be
        # handed out on a LAN or public address.
        try:
            ip = ipaddress.ip_address(c.turn_host)
        except ValueError:
            raise SystemExit("[tailgate] [calls] turn_host must be fivepi's Tailscale IPv4 address (tailscale ip -4)")
        if ip.version != 4 or ip not in ipaddress.ip_network("100.64.0.0/10"):
            raise SystemExit("[tailgate] [calls] turn_host must be a Tailscale address (100.64.0.0/10)")
    if not 1 <= c.turn_port <= 65535:
        raise SystemExit("[tailgate] [calls] turn_port must be a port number")
    if c.turn_secret and len(c.turn_secret) < 32:
        raise SystemExit("[tailgate] [calls] turn_secret is too short; generate it with: openssl rand -hex 32")

    name = str(bot_sec.get("name", "") or "").strip()[:40]
    c.bot_name = name or c.bot_name
    tok = str(bot_sec.get("token_sha256", "") or "").strip().lower()
    if tok and (len(tok) != 64 or any(ch not in "0123456789abcdef" for ch in tok)):
        raise SystemExit("[tailgate] [bot] token_sha256 must be 64 hex characters (sha256 of the bot's token)")
    c.bot_token_sha256 = tok

    c.data_dir = _resolve(os.environ.get("TAILGATE_DATA_DIR", "data"))

    up = os.environ.get("TAILGATE_UPLOAD_DIR") or str(uploads.get("dir", "")).strip()
    if up:
        c.upload_dir, c.upload_dir_explicit = _resolve(up), True
    else:
        c.upload_dir = c.data_dir / "uploads"
    mb = lambda key, default: int(float(uploads.get(key, default)) * MB)
    c.max_file_bytes = mb("max_file_mb", 1024)
    c.file_quota_bytes = mb("file_quota_mb", 1536)
    c.story_max_bytes = mb("story_max_mb", 300)
    c.story_quota_bytes = mb("story_quota_mb", 1024)
    c.min_free_disk_bytes = mb("min_free_disk_mb", 2048)
    c.story_video_max_seconds = float(uploads.get("story_video_max_seconds", 15))
    c.story_videos_per_day = int(uploads.get("story_videos_per_day", 10))
    return c
