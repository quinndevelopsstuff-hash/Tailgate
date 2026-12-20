"""Tailscale identity from `tailscale serve` request headers.

`tailscale serve` adds Tailscale-User-Login / Tailscale-User-Name /
Tailscale-User-Profile-Pic to requests it proxies from a tailnet user's
device. Non-ASCII values may arrive RFC 2047 encoded (=?utf-8?q?...?=).
These headers are only trustworthy because the app binds to 127.0.0.1.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
from dataclasses import dataclass
from email.header import decode_header, make_header

LOGIN_HEADER = "Tailscale-User-Login"
NAME_HEADER = "Tailscale-User-Name"
BOT_HEADER = "X-Orbit-Bot"
# The bot's own login. ".invalid" can never be a real Tailscale login, so it
# can't collide with a person, and it never appears in the allowlist file.
BOT_LOGIN = "orbit-bot@bot.invalid"

log = logging.getLogger("tailgate")


def _decode(value: str) -> str:
    value = (value or "").strip()
    if "=?" in value:
        try:
            return str(make_header(decode_header(value))).strip()
        except Exception:
            return value
    return value


@dataclass
class Identity:
    login: str          # normalized (lowercase)
    name: str           # Tailscale display name, may be empty

    @property
    def fallback_name(self) -> str:
        return self.name or self.login.split("@", 1)[0] or self.login


def from_headers(headers) -> Identity | None:
    login = _decode(headers.get(LOGIN_HEADER, "")).lower()
    if not login:
        return None
    name = _decode(headers.get(NAME_HEADER, ""))[:80]
    return Identity(login=login, name=name)


def resolve(headers, cfg) -> tuple[Identity | None, str | None]:
    """Who is this request? Returns (identity, None), (None, "missing") or
    (None, "bot_forbidden").

    It's the bot ONLY IF all hold: the Tailscale login is the admin's, the
    X-Orbit-Bot token hashes (SHA-256, constant-time compare) to
    [bot] token_sha256, and the bot feature is on. An X-Orbit-Bot header
    with any check failing is refused outright: never treated as the admin.
    The token itself is never logged."""
    ident = from_headers(headers)
    if ident is None:
        return None, "missing"
    if ident.login == BOT_LOGIN:
        # Only the token path below can produce the bot's identity.
        log.warning("Refused a request whose Tailscale login claims to be the bot")
        return None, "bot_forbidden"
    token = headers.get(BOT_HEADER)
    if token is None:
        return ident, None
    expected = getattr(cfg, "bot_token_sha256", "") or ""
    if not getattr(cfg, "bot_enabled", False):
        log.warning("Refused an %s request: the bot feature is off (login %s)", BOT_HEADER, ident.login)
        return None, "bot_forbidden"
    if ident.login != cfg.admin_login:
        log.warning("Refused an %s request from a non-admin login (%s)", BOT_HEADER, ident.login)
        return None, "bot_forbidden"
    got = hashlib.sha256(str(token).strip().encode("utf-8", "replace")).hexdigest()
    if not hmac.compare_digest(got, expected):
        log.warning("Refused an %s request: wrong bot token (login %s)", BOT_HEADER, ident.login)
        return None, "bot_forbidden"
    return Identity(login=BOT_LOGIN, name=cfg.bot_name), None


def header_names(headers) -> list[str]:
    """Names only, never values, for the debug page."""
    return sorted({k for k, _ in headers.items()}, key=str.lower)
