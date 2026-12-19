"""SQLite storage. Parameterized SQL only.

Data model (tables that exist now marked *, later ones sketched):

  * users(login PK, display_name, nickname, rules_version, first_seen, last_seen)
  * messages(id, room, author_login, kind, body, reply_to, created_at, expires_at)
      reply_to is a plain id, NOT a foreign key: when the original expires
      the reply keeps pointing at a missing row, which is how the client
      knows to show "original message expired". The quote preview is built
      by a join at read time; the original's text is never copied.
  * reactions(message_id -> messages ON DELETE CASCADE, login, emoji, created_at)
  * seen(login PK, message_id -> messages ON DELETE CASCADE, seen_at)
      Reactions and seen receipts hang off their message, so the normal
      expiry DELETE on messages removes them too (foreign_keys=ON).
    attachments(id, message_id -> messages ON DELETE CASCADE,
                story_id -> stories ON DELETE CASCADE,
                storage_name, original_name, mime, size_bytes,
                created_at, expires_at)                       -- file uploads
    stories(id, author_login, caption, created_at, expires_at) -- stories

Every expiring row either carries its own `expires_at` or cascades from a
row that does, so the sweeper stays "DELETE ... WHERE expires_at <= now".
Times are integer Unix milliseconds.

Privacy: secure_delete=ON overwrites deleted content inside the database
file, the WAL is checkpointed+truncated after deletes, and VACUUM runs
periodically to rebuild the file.
"""

from __future__ import annotations

import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    login         TEXT PRIMARY KEY,
    display_name  TEXT NOT NULL DEFAULT '',
    nickname      TEXT,
    rules_version INTEGER NOT NULL DEFAULT 0,
    first_seen    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    room         TEXT    NOT NULL DEFAULT 'main',
    author_login TEXT    NOT NULL,
    kind         TEXT    NOT NULL DEFAULT 'text',
    body         TEXT    NOT NULL,
    reply_to     INTEGER,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);
"""

# Columns added after Phase 1; added to existing databases on startup.
MIGRATIONS = [
    ("users", "rules_version", "ALTER TABLE users ADD COLUMN rules_version INTEGER NOT NULL DEFAULT 0"),
    ("messages", "reply_to", "ALTER TABLE messages ADD COLUMN reply_to INTEGER"),
]

SCHEMA_AFTER = """
CREATE INDEX IF NOT EXISTS idx_messages_expires ON messages(expires_at);
CREATE INDEX IF NOT EXISTS idx_messages_room_id ON messages(room, id);

CREATE TABLE IF NOT EXISTS reactions (
    message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    login      TEXT    NOT NULL,
    emoji      TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (message_id, login, emoji)
);

CREATE TABLE IF NOT EXISTS seen (
    login      TEXT    PRIMARY KEY,
    message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    seen_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_seen_message ON seen(message_id);
"""

REPLY_SNIPPET = 140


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
            for table, column, ddl in MIGRATIONS:
                cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
                if column not in cols:
                    conn.execute(ddl)
            conn.executescript(SCHEMA_AFTER)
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
        per call keeps things thread-safe under Flask-SocketIO threading.

        BEGIN IMMEDIATE takes the write lock up front. With a plain (deferred)
        BEGIN, a transaction that reads and then writes can fail instantly
        with "database is locked" if another write landed in between, because
        SQLite can't wait on a stale WAL snapshot. Transactions here are tiny,
        so serializing them costs nothing."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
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

    def set_rules_version(self, login: str, version: int) -> None:
        with self.tx() as conn:
            conn.execute("UPDATE users SET rules_version = ? WHERE login = ?", (version, login))

    def all_users(self) -> list[sqlite3.Row]:
        with self.tx() as conn:
            return conn.execute("SELECT login, display_name, nickname FROM users").fetchall()

    # ---- messages --------------------------------------------------------

    _MSG_SELECT = (
        "SELECT m.id, m.room, m.author_login, m.kind, m.body, m.reply_to, m.created_at, m.expires_at, "
        "u.display_name, u.nickname, "
        f"o.id AS r_id, substr(o.body, 1, {REPLY_SNIPPET + 1}) AS r_body, o.author_login AS r_author, "
        "o.expires_at AS r_expires, ou.display_name AS r_display_name, ou.nickname AS r_nickname "
        "FROM messages m "
        "LEFT JOIN users u ON u.login = m.author_login "
        "LEFT JOIN messages o ON o.id = m.reply_to "
        "LEFT JOIN users ou ON ou.login = o.author_login "
    )

    def message_alive(self, msg_id: int, room: str = "main") -> bool:
        with self.tx() as conn:
            return conn.execute(
                "SELECT 1 FROM messages WHERE id = ? AND room = ? AND expires_at > ?", (msg_id, room, now_ms())
            ).fetchone() is not None

    def add_message(self, author_login: str, body: str, lifetime_s: int,
                    reply_to: int | None = None, room: str = "main") -> sqlite3.Row | None:
        """Insert a message. Returns None if reply_to names a message that
        doesn't exist (or has expired)."""
        t = now_ms()
        with self.tx() as conn:
            if reply_to is not None and conn.execute(
                "SELECT 1 FROM messages WHERE id = ? AND room = ? AND expires_at > ?", (reply_to, room, t)
            ).fetchone() is None:
                return None
            cur = conn.execute(
                "INSERT INTO messages (room, author_login, kind, body, reply_to, created_at, expires_at) "
                "VALUES (?, ?, 'text', ?, ?, ?, ?)",
                (room, author_login, body, reply_to, t, t + lifetime_s * 1000),
            )
            return conn.execute(self._MSG_SELECT + "WHERE m.id = ?", (cur.lastrowid,)).fetchone()

    def recent_messages(self, limit: int, room: str = "main") -> list[sqlite3.Row]:
        with self.tx() as conn:
            rows = conn.execute(
                self._MSG_SELECT + "WHERE m.room = ? AND m.expires_at > ? ORDER BY m.id DESC LIMIT ?",
                (room, now_ms(), limit),
            ).fetchall()
        return list(reversed(rows))

    # ---- reactions -------------------------------------------------------

    def toggle_reaction(self, msg_id: int, login: str, emoji: str) -> dict[str, list[str]] | None:
        """Add or remove one reaction. Returns the message's reactions, or
        None if the message is gone."""
        t = now_ms()
        with self.tx() as conn:
            if conn.execute("SELECT 1 FROM messages WHERE id = ? AND expires_at > ?", (msg_id, t)).fetchone() is None:
                return None
            cur = conn.execute(
                "DELETE FROM reactions WHERE message_id = ? AND login = ? AND emoji = ?", (msg_id, login, emoji)
            )
            if cur.rowcount == 0:
                conn.execute(
                    "INSERT INTO reactions (message_id, login, emoji, created_at) VALUES (?, ?, ?, ?)",
                    (msg_id, login, emoji, t),
                )
            rows = conn.execute(
                "SELECT message_id, login, emoji FROM reactions WHERE message_id = ? ORDER BY created_at", (msg_id,)
            ).fetchall()
        return _group_reactions(rows).get(msg_id, {})

    def reactions_for_room(self, room: str = "main") -> dict[int, dict[str, list[str]]]:
        with self.tx() as conn:
            rows = conn.execute(
                "SELECT r.message_id, r.login, r.emoji FROM reactions r JOIN messages m ON m.id = r.message_id "
                "WHERE m.room = ? AND m.expires_at > ? ORDER BY r.created_at",
                (room, now_ms()),
            ).fetchall()
        return _group_reactions(rows)

    # ---- seen receipts ---------------------------------------------------

    def set_seen(self, login: str, msg_id: int) -> bool:
        """Move a user's last-seen pointer forward (never backward).
        Returns True if it changed."""
        t = now_ms()
        with self.tx() as conn:
            if conn.execute("SELECT 1 FROM messages WHERE id = ? AND expires_at > ?", (msg_id, t)).fetchone() is None:
                return False
            cur = conn.execute(
                "INSERT INTO seen (login, message_id, seen_at) VALUES (?, ?, ?) "
                "ON CONFLICT(login) DO UPDATE SET message_id = excluded.message_id, seen_at = excluded.seen_at "
                "WHERE excluded.message_id > seen.message_id",
                (login, msg_id, t),
            )
            return cur.rowcount > 0

    def all_seen(self) -> dict[str, int]:
        with self.tx() as conn:
            return {r["login"]: r["message_id"] for r in conn.execute("SELECT login, message_id FROM seen")}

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


def _group_reactions(rows) -> dict[int, dict[str, list[str]]]:
    out: dict[int, dict[str, list[str]]] = {}
    for r in rows:
        out.setdefault(r["message_id"], {}).setdefault(r["emoji"], []).append(r["login"])
    return out
