"""Small secrets kept in the data directory.

Each file is created once (mode 0600) and reused forever, so values derived
from it (opaque user ids, the VAPID key pair) stay stable across restarts.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from pathlib import Path


def read_or_create(path: Path, make: "callable[[], bytes]") -> bytes:
    """Return the file's bytes, creating it with make() first if missing.
    O_EXCL so two processes can't both create it; never overwritten."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        pass
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    data = make()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return path.read_bytes()
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return data


class UserIds:
    """Stable, opaque user ids, so Tailscale logins (email addresses) never
    reach other people's browsers. uid = HMAC-SHA256(secret, login), cut to
    96 bits. Without the secret file the ids can't be turned back into logins,
    not even by guessing addresses."""

    def __init__(self, data_dir: Path):
        self._key = read_or_create(data_dir / "user_id.key", lambda: secrets.token_bytes(32))
        self._cache: dict[str, str] = {}

    def uid(self, login: str) -> str:
        u = self._cache.get(login)
        if u is None:
            mac = hmac.new(self._key, login.encode("utf-8"), hashlib.sha256).digest()[:12]
            u = "u" + base64.urlsafe_b64encode(mac).decode("ascii")
            self._cache[login] = u
        return u

    def login_for(self, uid, candidates) -> str | None:
        """Map a uid from a browser back to a login, but only among the given
        candidate logins (e.g. the allowlist), so unknown ids resolve to None."""
        if not isinstance(uid, str) or len(uid) > 40:
            return None
        for login in candidates:
            if hmac.compare_digest(self.uid(login), uid):
                return login
        return None
