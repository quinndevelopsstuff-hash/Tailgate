"""Tailscale identity from `tailscale serve` request headers.

`tailscale serve` adds Tailscale-User-Login / Tailscale-User-Name /
Tailscale-User-Profile-Pic to requests it proxies from a tailnet user's
device. Non-ASCII values may arrive RFC 2047 encoded (=?utf-8?q?...?=).
These headers are only trustworthy because the app binds to 127.0.0.1.
"""

from __future__ import annotations

from dataclasses import dataclass
from email.header import decode_header, make_header

LOGIN_HEADER = "Tailscale-User-Login"
NAME_HEADER = "Tailscale-User-Name"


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


def header_names(headers) -> list[str]:
    """Names only, never values, for the debug page."""
    return sorted({k for k, _ in headers.items()}, key=str.lower)
