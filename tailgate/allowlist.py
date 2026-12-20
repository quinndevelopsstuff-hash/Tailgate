"""The allowlist: one Tailscale login per line in a plain text file.

Lines starting with '#' are comments. The file is re-read automatically when
it changes on disk, so you can edit it over SSH without restarting. The admin
page can add and remove logins; edits keep your comments intact.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path


def normalize(login: str) -> str:
    return login.strip().lower()


class Allowlist:
    def __init__(self, path: Path, admin_login: str, bot_login: str = ""):
        self.path = path
        self.admin_login = admin_login
        # Orbit Bot's login while the [bot] feature is on (else ""). Allowed
        # in, but never listed in or written to the file.
        self.bot_login = bot_login
        self._lock = threading.Lock()
        self._mtime: float | None = None
        self._logins: set[str] = set()

    def _parse_line(self, line: str) -> str | None:
        s = line.split("#", 1)[0].strip()
        return normalize(s) if s else None

    def _reload_if_changed(self) -> None:
        try:
            mtime = self.path.stat().st_mtime
        except FileNotFoundError:
            self._mtime, self._logins = None, set()
            return
        if mtime == self._mtime:
            return
        logins = set()
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                login = self._parse_line(line)
                if login:
                    logins.add(login)
        self._mtime, self._logins = mtime, logins

    def is_allowed(self, login: str) -> bool:
        login = normalize(login)
        if not login:
            return False
        if self.admin_login and login == self.admin_login:
            return True
        if login.endswith(".invalid"):
            return bool(self.bot_login) and login == self.bot_login
        with self._lock:
            self._reload_if_changed()
            return login in self._logins

    def logins(self) -> list[str]:
        with self._lock:
            self._reload_if_changed()
            return sorted(self._logins)

    def _write_lines(self, lines: list[str]) -> None:
        # Rewritten in place (not temp file + rename) so the systemd unit only
        # needs write access to this one file, not the whole project dir.
        with self.path.open("w", encoding="utf-8") as f:
            f.writelines(lines)
            f.flush()
            os.fsync(f.fileno())
        self._mtime = None  # force re-read

    def remove(self, login: str) -> bool:
        login = normalize(login)
        with self._lock:
            if not self.path.exists():
                return False
            with self.path.open(encoding="utf-8") as f:
                lines = f.readlines()
            kept = [ln for ln in lines if self._parse_line(ln) != login]
            if len(kept) == len(lines):
                return False
            self._write_lines(kept)
            return True

    def add(self, login: str) -> bool:
        login = normalize(login)
        if not login or any(ch.isspace() or ch == "#" for ch in login) or login.endswith(".invalid"):
            return False
        with self._lock:
            self._reload_if_changed()
            if login in self._logins:
                return False
            lines = []
            if self.path.exists():
                with self.path.open(encoding="utf-8") as f:
                    lines = f.readlines()
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            lines.append(login + "\n")
            self._write_lines(lines)
            return True
