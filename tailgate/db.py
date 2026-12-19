"""SQLite storage. Parameterized SQL only.

Data model (Phase 1 tables marked *, later phases sketched so they slot in):

  * users(login PK, display_name, nickname, first_seen, last_seen)
  * messages(id, room, author_login, kind, body, created_at, expires_at)
      kind = 'text' now; Phase 2 adds 'file' messages whose body is an
      optional caption and whose payload lives in `attachments`.
    attachments(id, message_id -> messages ON DELETE CASCADE,
                story_id -> stories ON DELETE CASCADE,
                storage_name, original_name, mime, size_bytes,
                created_at, expires_at)                       -- Phase 2
    stories(id, author_login, caption, created_at, expires_at) -- Phase 3

Every expiring row carries its own `expires_at`, so the sweeper is just
"DELETE ... WHERE expires_at <= now" per table (plus unlinking files for
attachments). Times are integer Unix milliseconds.

Privacy: secure_delete=ON overwrites deleted content inside the database
file, the WAL is checkpointed+truncated after deletes, and VACUUM runs
periodically to rebuild the file.
"""

from __future__ import annotations

import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    login        TEXT PRIMARY KEY,
    display_name TEXT NOT NULL DEFAULT '',
    nickname     TEXT,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    room         TEXT    NOT NULL DEFAULT 'main',
    author_login TEXT    NOT NULL,
    kind         TEXT    NOT NULL DEFAULT 'text',
    body         TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_expires ON messages(expires_at);
CREATE INDEX IF NOT EXISTS idx_messages_room_id ON messages(room, id);
"""


def now_ms() -> int:
    return int(time.time() * 1000)


class Database:
    def __init__(self, path: Path):
        self.path = path
        self.dirty = False  # anything deleted since the last VACUUM?
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    @contextmanager
    def tx(self):
        """A short-lived connection wrapped in a transaction. A connection
        per call keeps things thread-safe under Flask-SocketIO threading."""
        conn = self._connect()
        try:
            conn.execute("BEGIN")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    # ---- users -----------------------------------------------------------

    def touch_user(self, login: str, display_name: str) -> None:
        t = now_ms()
        with self.tx() as conn:
            conn.execute(
                "INSERT INTO users (login, display_name, first_seen, last_seen) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(login) DO UPDATE SET display_name = excluded.display_name, last_seen = excluded.last_seen",
                (login, display_name, t, t),
            )

    def get_user(self, login: str) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute("SELECT * FROM users WHERE login = ?", (login,)).fetchone()

    def set_nickname(self, login: str, nickname: str | None) -> None:
        with self.tx() as conn:
            conn.execute("UPDATE users SET nickname = ? WHERE login = ?", (nickname, login))

    # ---- messages --------------------------------------------------------

    _MSG_SELECT = (
        "SELECT m.id, m.room, m.author_login, m.kind, m.body, m.created_at, m.expires_at, "
        "u.display_name, u.nickname FROM messages m LEFT JOIN users u ON u.login = m.author_login "
    )

    def add_message(self, author_login: str, body: str, lifetime_s: int, room: str = "main") -> sqlite3.Row:
        t = now_ms()
        with self.tx() as conn:
            cur = conn.execute(
                "INSERT INTO messages (room, author_login, kind, body, created_at, expires_at) "
                "VALUES (?, ?, 'text', ?, ?, ?)",
                (room, author_login, body, t, t + lifetime_s * 1000),
            )
            return conn.execute(self._MSG_SELECT + "WHERE m.id = ?", (cur.lastrowid,)).fetchone()

    def recent_messages(self, limit: int, room: str = "main") -> list[sqlite3.Row]:
        with self.tx() as conn:
            rows = conn.execute(
                self._MSG_SELECT + "WHERE m.room = ? AND m.expires_at > ? ORDER BY m.id DESC LIMIT ?",
                (room, now_ms(), limit),
            ).fetchall()
        return list(reversed(rows))

    def delete_message(self, msg_id: int) -> bool:
        with self.tx() as conn:
            cur = conn.execute("DELETE FROM messages WHERE id = ?", (msg_id,))
            deleted = cur.rowcount > 0
        if deleted:
            self.dirty = True
            self.checkpoint()
        return deleted

    def delete_expired(self) -> list[int]:
        """Real deletes of everything past its expiry. Returns deleted ids."""
        with self.tx() as conn:
            t = now_ms()
            ids = [r[0] for r in conn.execute("SELECT id FROM messages WHERE expires_at <= ?", (t,))]
            if ids:
                conn.execute("DELETE FROM messages WHERE expires_at <= ?", (t,))
        if ids:
            self.dirty = True
            self.checkpoint()
        return ids

    # ---- maintenance -----------------------------------------------------

    def checkpoint(self) -> None:
        """Flush the WAL into the main file and truncate it, so deleted rows
        don't linger in tailgate.db-wal."""
        conn = self._connect()
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            conn.close()

    def vacuum(self) -> None:
        conn = self._connect()
        try:
            conn.execute("VACUUM")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self.dirty = False
        finally:
            conn.close()
