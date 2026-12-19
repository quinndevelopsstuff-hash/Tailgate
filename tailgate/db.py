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
  * files(id, owner_login, storage_name, original_name, size_bytes,
          preview_mime, created_at, expires_at)
      storage_name is a random uuid4 hex; the bytes live at
      <upload_dir>/files/<storage_name>. original_name is display-only and
      never touches the filesystem. preview_mime is set only for JPEG/PNG/
      GIF/WebP detected by magic bytes (never SVG).
  * stories(id, owner_login, kind 'photo'|'video', storage_name, mime,
            size_bytes, duration_ms, created_at, expires_at)
      Media at <upload_dir>/stories/<storage_name>, already metadata-stripped.
  * story_views(story_id -> stories ON DELETE CASCADE, login, viewed_at)
  * upload_events(login, kind, created_at)
      Timestamps only, for "max 10 videos per rolling 24h" (so deleting a
      story early doesn't give the slot back). Pruned after 24h.

Direct messages live in their OWN tables, never in `messages`, so no
group-chat query, broadcast or admin action can ever see or touch them:

  * dm_conversations(id TEXT PK, user_a, user_b, created_at, expires_at)
      id is a random 144-bit token (not guessable, not sequential).
      user_a < user_b, one row per pair. expires_at moves forward to the
      newest message's expiry; an expired row with no messages is deleted.
  * dm_messages(seq INTEGER PK, id TEXT UNIQUE, conversation_id -> CASCADE,
                author_login, body, reply_to, created_at, expires_at)
      seq orders messages internally and is never sent to clients; clients
      only see the random `id`, so ids don't leak how many DMs exist.
  * dm_reactions(message_seq -> dm_messages ON DELETE CASCADE, login, emoji)
  * dm_reads(conversation_id -> CASCADE, login, read_seq)
      Per-user "read up to" pointer: drives unread dots and "Seen".
  * dm_blocks(blocker, blocked, created_at)
      A safety setting, not content: kept until unblocked.
  * dm_reports(id, reporter, message_id, sender_login, body,
               message_created_at, created_at, expires_at)
      A copy of ONE reported message for the admin. Expires 24h after the
      report. No conversation id is stored, so reports can't be used to
      browse a conversation.

Phase 8 ("+" menu):

  * messages.data / dm_messages.kind + .data
      kind is 'text', 'poll', 'plan', 'dice', 'photo', 'video' or 'file';
      data is server-built JSON (see extras.py). body is always a plain-text
      summary, so previews, quotes, reports and the admin page keep working.
      A short-fuse message is just a text message with an earlier expires_at.
  * attachments(id TEXT PK, scope, message_key, owner_login, kind,
                storage_name, mime, original_name, size_bytes, created_at,
                expires_at)
      Photos/videos/files sent in a chat. scope is 'main' or a DM
      conversation id; message_key is the group message id or the DM's
      public id. Bytes at <upload_dir>/chat/<storage_name>. Counted toward
      the owner's files quota together with the Files tab. Deleted with
      their message (expiry or admin) by the upload sweeper.
  * viewonce_opens(scope, message_key, login)
      Who has opened a view-once photo (kind 'viewonce'). A row is written
      when the image is actually fetched, and a second one can't be: that
      primary key is what makes "once" hold. Pruned with the message.
  * msg_votes(message_id -> messages CASCADE, login, choice)
    dm_msg_votes(message_seq -> dm_messages CASCADE, login, choice)
      Poll votes (choice = option index) and plan answers (in/maybe/out).

Every expiring row either carries its own `expires_at` or cascades from a
row that does, so the sweeper stays "DELETE ... WHERE expires_at <= now".
Times are integer Unix milliseconds.

Privacy: secure_delete=ON overwrites deleted content inside the database
file, the WAL is checkpointed+truncated after deletes, and VACUUM runs
periodically to rebuild the file.
"""

from __future__ import annotations

import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 6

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
    expires_at   INTEGER NOT NULL,
    data         TEXT
);
"""

# Columns added after Phase 1; added to existing databases on startup.
MIGRATIONS = [
    ("users", "rules_version", "ALTER TABLE users ADD COLUMN rules_version INTEGER NOT NULL DEFAULT 0"),
    ("messages", "reply_to", "ALTER TABLE messages ADD COLUMN reply_to INTEGER"),
    ("messages", "data", "ALTER TABLE messages ADD COLUMN data TEXT"),
]
# Same, for tables created in SCHEMA_AFTER (run after it).
MIGRATIONS_AFTER = [
    ("dm_messages", "kind", "ALTER TABLE dm_messages ADD COLUMN kind TEXT NOT NULL DEFAULT 'text'"),
    ("dm_messages", "data", "ALTER TABLE dm_messages ADD COLUMN data TEXT"),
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

CREATE TABLE IF NOT EXISTS files (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_login   TEXT    NOT NULL,
    storage_name  TEXT    NOT NULL UNIQUE,
    original_name TEXT    NOT NULL,
    size_bytes    INTEGER NOT NULL,
    preview_mime  TEXT,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_expires ON files(expires_at);
CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_login);

CREATE TABLE IF NOT EXISTS stories (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_login  TEXT    NOT NULL,
    kind         TEXT    NOT NULL,
    storage_name TEXT    NOT NULL UNIQUE,
    mime         TEXT    NOT NULL,
    size_bytes   INTEGER NOT NULL,
    duration_ms  INTEGER,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_stories_expires ON stories(expires_at);
CREATE INDEX IF NOT EXISTS idx_stories_owner ON stories(owner_login);

CREATE TABLE IF NOT EXISTS story_views (
    story_id  INTEGER NOT NULL REFERENCES stories(id) ON DELETE CASCADE,
    login     TEXT    NOT NULL,
    viewed_at INTEGER NOT NULL,
    PRIMARY KEY (story_id, login)
);

CREATE TABLE IF NOT EXISTS upload_events (
    login      TEXT    NOT NULL,
    kind       TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_upload_events ON upload_events(login, kind, created_at);

CREATE TABLE IF NOT EXISTS dm_conversations (
    id         TEXT    PRIMARY KEY,
    user_a     TEXT    NOT NULL,
    user_b     TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    UNIQUE (user_a, user_b),
    CHECK (user_a < user_b)
);
CREATE INDEX IF NOT EXISTS idx_dm_conv_b ON dm_conversations(user_b);

CREATE TABLE IF NOT EXISTS dm_messages (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    id              TEXT    NOT NULL UNIQUE,
    conversation_id TEXT    NOT NULL REFERENCES dm_conversations(id) ON DELETE CASCADE,
    author_login    TEXT    NOT NULL,
    body            TEXT    NOT NULL,
    reply_to        TEXT,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    kind            TEXT    NOT NULL DEFAULT 'text',
    data            TEXT
);
CREATE INDEX IF NOT EXISTS idx_dm_messages_conv ON dm_messages(conversation_id, seq);
CREATE INDEX IF NOT EXISTS idx_dm_messages_expires ON dm_messages(expires_at);

CREATE TABLE IF NOT EXISTS dm_reactions (
    message_seq INTEGER NOT NULL REFERENCES dm_messages(seq) ON DELETE CASCADE,
    login       TEXT    NOT NULL,
    emoji       TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (message_seq, login, emoji)
);

CREATE TABLE IF NOT EXISTS dm_reads (
    conversation_id TEXT    NOT NULL REFERENCES dm_conversations(id) ON DELETE CASCADE,
    login           TEXT    NOT NULL,
    read_seq        INTEGER NOT NULL,
    read_at         INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, login)
);

CREATE TABLE IF NOT EXISTS dm_blocks (
    blocker    TEXT    NOT NULL,
    blocked    TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (blocker, blocked)
);

CREATE TABLE IF NOT EXISTS dm_reports (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    reporter           TEXT    NOT NULL,
    message_id         TEXT    NOT NULL,
    sender_login       TEXT    NOT NULL,
    body               TEXT    NOT NULL,
    message_created_at INTEGER NOT NULL,
    created_at         INTEGER NOT NULL,
    expires_at         INTEGER NOT NULL,
    UNIQUE (reporter, message_id)
);
CREATE INDEX IF NOT EXISTS idx_dm_reports_expires ON dm_reports(expires_at);

-- Web push: one row per device (endpoint). Endpoint and keys are secrets.
CREATE TABLE IF NOT EXISTS push_subscriptions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    login      TEXT    NOT NULL,
    endpoint   TEXT    NOT NULL UNIQUE,
    p256dh     TEXT    NOT NULL,
    auth       TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_push_subscriptions_login ON push_subscriptions(login);

CREATE TABLE IF NOT EXISTS attachments (
    id            TEXT    PRIMARY KEY,
    scope         TEXT    NOT NULL,
    message_key   TEXT    NOT NULL,
    owner_login   TEXT    NOT NULL,
    kind          TEXT    NOT NULL,
    storage_name  TEXT    NOT NULL UNIQUE,
    mime          TEXT    NOT NULL,
    original_name TEXT    NOT NULL,
    size_bytes    INTEGER NOT NULL,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attachments_expires ON attachments(expires_at);
CREATE INDEX IF NOT EXISTS idx_attachments_owner ON attachments(owner_login);
CREATE INDEX IF NOT EXISTS idx_attachments_msg ON attachments(scope, message_key);

CREATE TABLE IF NOT EXISTS viewonce_opens (
    scope       TEXT    NOT NULL,
    message_key TEXT    NOT NULL,
    login       TEXT    NOT NULL,
    opened_at   INTEGER NOT NULL,
    PRIMARY KEY (scope, message_key, login)
);

CREATE TABLE IF NOT EXISTS msg_votes (
    message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    login      TEXT    NOT NULL,
    choice     TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (message_id, login, choice)
);

CREATE TABLE IF NOT EXISTS dm_msg_votes (
    message_seq INTEGER NOT NULL REFERENCES dm_messages(seq) ON DELETE CASCADE,
    login       TEXT    NOT NULL,
    choice      TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (message_seq, login, choice)
);

CREATE TABLE IF NOT EXISTS push_prefs (
    login TEXT PRIMARY KEY,
    dm    INTEGER NOT NULL DEFAULT 1,
    chat  INTEGER NOT NULL DEFAULT 0,
    story INTEGER NOT NULL DEFAULT 0
);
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
            for table, column, ddl in MIGRATIONS_AFTER:
                cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
                if column not in cols:
                    conn.execute(ddl)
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
        "SELECT m.id, m.room, m.author_login, m.kind, m.body, m.reply_to, m.created_at, m.expires_at, m.data, "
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
                    reply_to: int | None = None, room: str = "main", *,
                    kind: str = "text", data: str | None = None,
                    attachment: dict | None = None) -> sqlite3.Row | None:
        """Insert a message (and its attachment row, in the same transaction).
        Returns None if reply_to names a message that doesn't exist (or has
        expired)."""
        t = now_ms()
        expires = t + lifetime_s * 1000
        with self.tx() as conn:
            if reply_to is not None and conn.execute(
                "SELECT 1 FROM messages WHERE id = ? AND room = ? AND expires_at > ?", (reply_to, room, t)
            ).fetchone() is None:
                return None
            cur = conn.execute(
                "INSERT INTO messages (room, author_login, kind, body, reply_to, created_at, expires_at, data) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (room, author_login, kind, body, reply_to, t, expires, data),
            )
            if attachment is not None:
                self._insert_attachment(conn, attachment, "main", str(cur.lastrowid), author_login, t, expires)
            return conn.execute(self._MSG_SELECT + "WHERE m.id = ?", (cur.lastrowid,)).fetchone()

    @staticmethod
    def _insert_attachment(conn, a: dict, scope: str, key: str, owner: str, t: int, expires: int) -> None:
        conn.execute(
            "INSERT INTO attachments (id, scope, message_key, owner_login, kind, storage_name, mime, original_name, "
            "size_bytes, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (a["id"], scope, key, owner, a["kind"], a["storage_name"], a["mime"], a["name"], a["size"], t, expires),
        )

    def get_message(self, msg_id: int, room: str = "main") -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute(self._MSG_SELECT + "WHERE m.id = ? AND m.room = ? AND m.expires_at > ?",
                                (msg_id, room, now_ms())).fetchone()

    def next_expiry(self) -> int | None:
        """Earliest expires_at of any live group or direct message."""
        with self.tx() as conn:
            r = conn.execute("SELECT MIN(x) FROM (SELECT MIN(expires_at) AS x FROM messages "
                             "UNION ALL SELECT MIN(expires_at) FROM dm_messages)").fetchone()
        return r[0] if r else None

    def has_short_fuse(self) -> bool:
        t = now_ms()
        with self.tx() as conn:
            return conn.execute(
                "SELECT EXISTS(SELECT 1 FROM messages WHERE data LIKE '{\"fuse\":%' AND expires_at > ?) "
                "OR EXISTS(SELECT 1 FROM dm_messages WHERE data LIKE '{\"fuse\":%' AND expires_at > ?)",
                (t, t)).fetchone()[0] == 1

    # ---- poll votes and plan answers ----------------------------------------
    # The caller checked who may vote (group: any allowed user; DM: a
    # participant) and validated `choice` against the message (extras.py).

    @staticmethod
    def _apply_vote(conn, table: str, col: str, key, login: str, choice: str, multi: bool, t: int) -> None:
        exists = conn.execute(f"SELECT 1 FROM {table} WHERE {col} = ? AND login = ? AND choice = ?",
                              (key, login, choice)).fetchone() is not None
        if multi:
            # multiple-choice poll: each option toggles on its own
            if exists:
                conn.execute(f"DELETE FROM {table} WHERE {col} = ? AND login = ? AND choice = ?", (key, login, choice))
            else:
                conn.execute(f"INSERT INTO {table} ({col}, login, choice, created_at) VALUES (?, ?, ?, ?)",
                             (key, login, choice, t))
            return
        # one answer per person: replace it (tapping your current answer takes it back)
        conn.execute(f"DELETE FROM {table} WHERE {col} = ? AND login = ?", (key, login))
        if not exists:
            conn.execute(f"INSERT INTO {table} ({col}, login, choice, created_at) VALUES (?, ?, ?, ?)",
                         (key, login, choice, t))

    def vote(self, msg_id: int, login: str, check) -> tuple[sqlite3.Row | None, dict, str | None]:
        """check(kind, data) -> (choice, multi) or raises. Returns (row, votes, error)."""
        t = now_ms()
        with self.tx() as conn:
            row = conn.execute(self._MSG_SELECT + "WHERE m.id = ? AND m.room = 'main' AND m.expires_at > ?",
                               (msg_id, t)).fetchone()
            if row is None:
                return None, {}, "not_found"
            choice, multi = check(row["kind"], row["data"])
            self._apply_vote(conn, "msg_votes", "message_id", msg_id, login, choice, multi, t)
            rows = conn.execute("SELECT message_id, login, choice FROM msg_votes WHERE message_id = ? "
                                "ORDER BY created_at", (msg_id,)).fetchall()
        return row, _group_votes(rows).get(msg_id, {}), None

    def set_message_data(self, msg_id: int, data: str) -> None:
        with self.tx() as conn:
            conn.execute("UPDATE messages SET data = ? WHERE id = ?", (data, msg_id))

    def votes_for_room(self, room: str = "main") -> dict[int, dict[str, list[str]]]:
        with self.tx() as conn:
            rows = conn.execute(
                "SELECT v.message_id, v.login, v.choice FROM msg_votes v JOIN messages m ON m.id = v.message_id "
                "WHERE m.room = ? AND m.expires_at > ? ORDER BY v.created_at", (room, now_ms())).fetchall()
        return _group_votes(rows)

    def votes_for(self, msg_id: int) -> dict[str, list[str]]:
        with self.tx() as conn:
            rows = conn.execute("SELECT message_id, login, choice FROM msg_votes WHERE message_id = ? "
                                "ORDER BY created_at", (msg_id,)).fetchall()
        return _group_votes(rows).get(msg_id, {})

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

    # ---- files ------------------------------------------------------------

    _FILE_SELECT = (
        "SELECT f.id, f.owner_login, f.storage_name, f.original_name, f.size_bytes, f.preview_mime, "
        "f.created_at, f.expires_at, u.display_name, u.nickname "
        "FROM files f LEFT JOIN users u ON u.login = f.owner_login "
    )

    def file_usage(self, login: str) -> int:
        """Bytes counted toward the files quota: the Files tab plus chat attachments."""
        t = now_ms()
        with self.tx() as conn:
            return conn.execute(
                "SELECT (SELECT COALESCE(SUM(size_bytes), 0) FROM files WHERE owner_login = ? AND expires_at > ?) "
                "+ (SELECT COALESCE(SUM(size_bytes), 0) FROM attachments WHERE owner_login = ? AND expires_at > ?)",
                (login, t, login, t),
            ).fetchone()[0]

    # ---- chat attachments -------------------------------------------------

    def get_attachment(self, att_id: str) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute("SELECT * FROM attachments WHERE id = ? AND expires_at > ?", (att_id, now_ms())).fetchone()

    def dead_attachments(self) -> list[sqlite3.Row]:
        """Expired attachments, and ones whose message is gone (admin delete)."""
        with self.tx() as conn:
            return conn.execute(
                "SELECT a.id, a.storage_name FROM attachments a WHERE a.expires_at <= ? "
                "OR (a.scope = 'main' AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.id = CAST(a.message_key AS INTEGER))) "
                "OR (a.scope != 'main' AND NOT EXISTS (SELECT 1 FROM dm_messages d WHERE d.id = a.message_key))",
                (now_ms(),)).fetchall()

    def delete_attachment_rows(self, ids: list[str]) -> None:
        if not ids:
            return
        with self.tx() as conn:
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                conn.execute(f"DELETE FROM attachments WHERE id IN ({','.join('?' * len(chunk))})", chunk)
        self.dirty = True
        self.checkpoint()

    def attachment_for_message(self, scope: str, key: str) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute("SELECT * FROM attachments WHERE scope = ? AND message_key = ? AND expires_at > ?",
                                (scope, key, now_ms())).fetchone()

    def viewonce_mark(self, scope: str, key: str, login: str) -> bool:
        """Record that login opened it. False if they already had: refuse the fetch."""
        with self.tx() as conn:
            cur = conn.execute("INSERT OR IGNORE INTO viewonce_opens (scope, message_key, login, opened_at) "
                               "VALUES (?, ?, ?, ?)", (scope, key, login, now_ms()))
            return cur.rowcount == 1

    def viewonce_opened(self, scope: str, key: str) -> list[str]:
        with self.tx() as conn:
            return [r[0] for r in conn.execute(
                "SELECT login FROM viewonce_opens WHERE scope = ? AND message_key = ? ORDER BY opened_at",
                (scope, key))]

    def prune_viewonce(self) -> None:
        with self.tx() as conn:
            conn.execute(
                "DELETE FROM viewonce_opens WHERE "
                "(scope = 'main' AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.id = CAST(message_key AS INTEGER))) "
                "OR (scope != 'main' AND NOT EXISTS (SELECT 1 FROM dm_messages d WHERE d.id = message_key))")

    def all_attachment_names(self) -> set[str]:
        with self.tx() as conn:
            return {r[0] for r in conn.execute("SELECT storage_name FROM attachments")}

    def add_file(self, login: str, storage_name: str, name: str, size: int,
                 preview_mime: str | None, lifetime_s: int) -> sqlite3.Row:
        t = now_ms()
        with self.tx() as conn:
            cur = conn.execute(
                "INSERT INTO files (owner_login, storage_name, original_name, size_bytes, preview_mime, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (login, storage_name, name, size, preview_mime, t, t + lifetime_s * 1000),
            )
            return conn.execute(self._FILE_SELECT + "WHERE f.id = ?", (cur.lastrowid,)).fetchone()

    def list_files(self) -> list[sqlite3.Row]:
        with self.tx() as conn:
            return conn.execute(self._FILE_SELECT + "WHERE f.expires_at > ? ORDER BY f.id DESC", (now_ms(),)).fetchall()

    def get_file(self, file_id: int) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute(self._FILE_SELECT + "WHERE f.id = ? AND f.expires_at > ?", (file_id, now_ms())).fetchone()

    # ---- stories ----------------------------------------------------------

    _STORY_SELECT = (
        "SELECT s.id, s.owner_login, s.kind, s.storage_name, s.mime, s.size_bytes, s.duration_ms, "
        "s.created_at, s.expires_at, u.display_name, u.nickname, "
        "(SELECT COUNT(*) FROM story_views v WHERE v.story_id = s.id) AS view_count "
        "FROM stories s LEFT JOIN users u ON u.login = s.owner_login "
    )

    def story_usage(self, login: str) -> int:
        with self.tx() as conn:
            return conn.execute(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM stories WHERE owner_login = ? AND expires_at > ?",
                (login, now_ms()),
            ).fetchone()[0]

    def videos_last_24h(self, login: str) -> int:
        with self.tx() as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM upload_events WHERE login = ? AND kind = 'story_video' AND created_at > ?",
                (login, now_ms() - 24 * 3600 * 1000),
            ).fetchone()[0]

    def add_story(self, login: str, kind: str, storage_name: str, mime: str, size: int,
                  duration_ms: int | None, lifetime_s: int) -> sqlite3.Row:
        t = now_ms()
        with self.tx() as conn:
            cur = conn.execute(
                "INSERT INTO stories (owner_login, kind, storage_name, mime, size_bytes, duration_ms, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (login, kind, storage_name, mime, size, duration_ms, t, t + lifetime_s * 1000),
            )
            if kind == "video":
                conn.execute("INSERT INTO upload_events (login, kind, created_at) VALUES (?, 'story_video', ?)", (login, t))
            return conn.execute(self._STORY_SELECT + "WHERE s.id = ?", (cur.lastrowid,)).fetchone()

    def list_stories(self) -> list[sqlite3.Row]:
        with self.tx() as conn:
            return conn.execute(self._STORY_SELECT + "WHERE s.expires_at > ? ORDER BY s.id", (now_ms(),)).fetchall()

    def get_story(self, story_id: int) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute(self._STORY_SELECT + "WHERE s.id = ? AND s.expires_at > ?", (story_id, now_ms())).fetchone()

    def stories_seen_by(self, login: str) -> set[int]:
        with self.tx() as conn:
            return {r[0] for r in conn.execute("SELECT story_id FROM story_views WHERE login = ?", (login,))}

    def add_story_view(self, story_id: int, login: str) -> bool:
        """Record a view. Returns True if it's a new viewer."""
        with self.tx() as conn:
            row = conn.execute("SELECT owner_login FROM stories WHERE id = ? AND expires_at > ?", (story_id, now_ms())).fetchone()
            if row is None or row[0] == login:
                return False
            cur = conn.execute(
                "INSERT OR IGNORE INTO story_views (story_id, login, viewed_at) VALUES (?, ?, ?)", (story_id, login, now_ms())
            )
            return cur.rowcount > 0

    def story_viewers(self, story_id: int) -> list[sqlite3.Row]:
        with self.tx() as conn:
            return conn.execute(
                "SELECT v.login, v.viewed_at, u.display_name, u.nickname FROM story_views v "
                "LEFT JOIN users u ON u.login = v.login WHERE v.story_id = ? ORDER BY v.viewed_at DESC",
                (story_id,),
            ).fetchall()

    # ---- upload removal (files and stories share the shape) ----------------
    # Callers unlink the files on disk FIRST, then delete the rows, so a crash
    # in between leaves a row pointing at nothing (retried next sweep) rather
    # than an unreferenced file full of someone's data.

    _UPLOAD_TABLES = ("files", "stories")

    def expired_uploads(self, table: str) -> list[sqlite3.Row]:
        assert table in self._UPLOAD_TABLES
        with self.tx() as conn:
            return conn.execute(f"SELECT id, storage_name FROM {table} WHERE expires_at <= ?", (now_ms(),)).fetchall()

    def upload_row(self, table: str, row_id: int) -> sqlite3.Row | None:
        assert table in self._UPLOAD_TABLES
        with self.tx() as conn:
            return conn.execute(f"SELECT id, owner_login, storage_name FROM {table} WHERE id = ?", (row_id,)).fetchone()

    def delete_upload_rows(self, table: str, ids: list[int]) -> None:
        assert table in self._UPLOAD_TABLES
        if not ids:
            return
        with self.tx() as conn:
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                conn.execute(f"DELETE FROM {table} WHERE id IN ({','.join('?' * len(chunk))})", chunk)
        self.dirty = True
        self.checkpoint()

    def all_storage_names(self, table: str) -> set[str]:
        assert table in self._UPLOAD_TABLES
        with self.tx() as conn:
            return {r[0] for r in conn.execute(f"SELECT storage_name FROM {table}")}

    def prune_upload_events(self) -> None:
        with self.tx() as conn:
            conn.execute("DELETE FROM upload_events WHERE created_at <= ?", (now_ms() - 24 * 3600 * 1000,))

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

    # ---- direct messages ---------------------------------------------------
    # Nothing here checks WHO is asking: every caller in dms.py first proves
    # the login is a participant (dm_get_conversation + membership check).
    # Every message lookup is also scoped to its conversation, so a message
    # id from one conversation is useless in another.

    _DM_SELECT = (
        "SELECT m.seq, m.id, m.conversation_id, m.author_login, m.body, m.reply_to, m.created_at, m.expires_at, "
        "m.kind, m.data, u.display_name, u.nickname, "
        f"o.id AS r_id, substr(o.body, 1, {REPLY_SNIPPET + 1}) AS r_body, o.author_login AS r_author, "
        "o.expires_at AS r_expires, ou.display_name AS r_display_name, ou.nickname AS r_nickname "
        "FROM dm_messages m "
        "LEFT JOIN users u ON u.login = m.author_login "
        "LEFT JOIN dm_messages o ON o.id = m.reply_to AND o.conversation_id = m.conversation_id "
        "LEFT JOIN users ou ON ou.login = o.author_login "
    )

    def dm_get_conversation(self, conv_id: str) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute("SELECT * FROM dm_conversations WHERE id = ?", (conv_id,)).fetchone()

    def dm_conversation_between(self, a: str, b: str) -> sqlite3.Row | None:
        a, b = sorted((a, b))
        with self.tx() as conn:
            return conn.execute("SELECT * FROM dm_conversations WHERE user_a = ? AND user_b = ?", (a, b)).fetchone()

    def dm_open_conversation(self, a: str, b: str, lifetime_s: int) -> sqlite3.Row:
        """Get or create the one conversation between two logins."""
        a, b = sorted((a, b))
        t = now_ms()
        with self.tx() as conn:
            row = conn.execute("SELECT * FROM dm_conversations WHERE user_a = ? AND user_b = ?", (a, b)).fetchone()
            if row is not None:
                return row
            conv_id = secrets.token_urlsafe(18)
            conn.execute(
                "INSERT INTO dm_conversations (id, user_a, user_b, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                (conv_id, a, b, t, t + lifetime_s * 1000),
            )
            return conn.execute("SELECT * FROM dm_conversations WHERE id = ?", (conv_id,)).fetchone()

    def dm_conversations_of(self, login: str) -> list[sqlite3.Row]:
        """All conversations a login is in (for joining Socket.IO rooms)."""
        with self.tx() as conn:
            return conn.execute(
                "SELECT * FROM dm_conversations WHERE user_a = ? OR user_b = ?", (login, login)
            ).fetchall()

    def dm_list(self, login: str) -> list[sqlite3.Row]:
        """Conversations with at least one live message, newest first, with
        the last message and whether `login` has unread messages."""
        t = now_ms()
        with self.tx() as conn:
            return conn.execute(
                "SELECT c.id, CASE WHEN c.user_a = ? THEN c.user_b ELSE c.user_a END AS other, "
                "m.id AS last_id, substr(m.body, 1, 121) AS last_body, m.author_login AS last_author, "
                "m.created_at AS last_created, m.expires_at AS last_expires, "
                "EXISTS (SELECT 1 FROM dm_messages x WHERE x.conversation_id = c.id AND x.expires_at > ? "
                "        AND x.author_login != ? AND x.seq > COALESCE((SELECT r.read_seq FROM dm_reads r "
                "        WHERE r.conversation_id = c.id AND r.login = ?), 0)) AS unread "
                "FROM dm_conversations c "
                "JOIN dm_messages m ON m.seq = (SELECT MAX(y.seq) FROM dm_messages y "
                "                               WHERE y.conversation_id = c.id AND y.expires_at > ?) "
                "WHERE c.user_a = ? OR c.user_b = ? "
                "ORDER BY m.seq DESC",
                (login, t, login, login, t, login, login),
            ).fetchall()

    def dm_add_message(self, conv_id: str, author: str, body: str, lifetime_s: int,
                       reply_to: str | None = None, *, kind: str = "text", data: str | None = None,
                       attachment: dict | None = None) -> sqlite3.Row | None:
        """Insert a DM. Returns None if reply_to isn't a live message in the
        SAME conversation. The author's read pointer moves to the new message."""
        t = now_ms()
        expires = t + lifetime_s * 1000
        with self.tx() as conn:
            if reply_to is not None and conn.execute(
                "SELECT 1 FROM dm_messages WHERE id = ? AND conversation_id = ? AND expires_at > ?",
                (reply_to, conv_id, t),
            ).fetchone() is None:
                return None
            public_id = secrets.token_urlsafe(9)
            cur = conn.execute(
                "INSERT INTO dm_messages (id, conversation_id, author_login, body, reply_to, created_at, expires_at, "
                "kind, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (public_id, conv_id, author, body, reply_to, t, expires, kind, data),
            )
            seq = cur.lastrowid
            if attachment is not None:
                self._insert_attachment(conn, attachment, conv_id, public_id, author, t, expires)
            conn.execute("UPDATE dm_conversations SET expires_at = MAX(expires_at, ?) WHERE id = ?", (expires, conv_id))
            self._dm_mark_read(conn, conv_id, author, seq, t)
            return conn.execute(self._DM_SELECT + "WHERE m.seq = ?", (seq,)).fetchone()

    def dm_history(self, conv_id: str, limit: int) -> list[sqlite3.Row]:
        with self.tx() as conn:
            rows = conn.execute(
                self._DM_SELECT + "WHERE m.conversation_id = ? AND m.expires_at > ? ORDER BY m.seq DESC LIMIT ?",
                (conv_id, now_ms(), limit),
            ).fetchall()
        return list(reversed(rows))

    def dm_reactions_for(self, conv_id: str) -> dict[str, dict[str, list[str]]]:
        with self.tx() as conn:
            rows = conn.execute(
                "SELECT m.id AS message_id, r.login, r.emoji FROM dm_reactions r "
                "JOIN dm_messages m ON m.seq = r.message_seq "
                "WHERE m.conversation_id = ? AND m.expires_at > ? ORDER BY r.created_at",
                (conv_id, now_ms()),
            ).fetchall()
        return _group_reactions(rows)

    def dm_get_message(self, conv_id: str, msg_id: str) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute(
                self._DM_SELECT + "WHERE m.id = ? AND m.conversation_id = ? AND m.expires_at > ?",
                (msg_id, conv_id, now_ms()),
            ).fetchone()

    def dm_vote(self, conv_id: str, msg_id: str, login: str, check) -> tuple[sqlite3.Row | None, dict, str | None]:
        """Like vote(), scoped to one conversation."""
        t = now_ms()
        with self.tx() as conn:
            row = conn.execute(self._DM_SELECT + "WHERE m.id = ? AND m.conversation_id = ? AND m.expires_at > ?",
                               (msg_id, conv_id, t)).fetchone()
            if row is None:
                return None, {}, "not_found"
            choice, multi = check(row["kind"], row["data"])
            self._apply_vote(conn, "dm_msg_votes", "message_seq", row["seq"], login, choice, multi, t)
            rows = conn.execute("SELECT ? AS message_id, login, choice FROM dm_msg_votes WHERE message_seq = ? "
                                "ORDER BY created_at", (msg_id, row["seq"])).fetchall()
        return row, _group_votes(rows).get(msg_id, {}), None

    def dm_votes_for(self, conv_id: str) -> dict[str, dict[str, list[str]]]:
        with self.tx() as conn:
            rows = conn.execute(
                "SELECT m.id AS message_id, v.login, v.choice FROM dm_msg_votes v "
                "JOIN dm_messages m ON m.seq = v.message_seq "
                "WHERE m.conversation_id = ? AND m.expires_at > ? ORDER BY v.created_at",
                (conv_id, now_ms())).fetchall()
        return _group_votes(rows)

    def dm_set_message_data(self, conv_id: str, msg_id: str, data: str) -> None:
        with self.tx() as conn:
            conn.execute("UPDATE dm_messages SET data = ? WHERE id = ? AND conversation_id = ?", (data, msg_id, conv_id))

    def dm_toggle_reaction(self, conv_id: str, msg_id: str, login: str, emoji: str) -> dict[str, list[str]] | None:
        t = now_ms()
        with self.tx() as conn:
            row = conn.execute(
                "SELECT seq FROM dm_messages WHERE id = ? AND conversation_id = ? AND expires_at > ?",
                (msg_id, conv_id, t),
            ).fetchone()
            if row is None:
                return None
            seq = row[0]
            cur = conn.execute(
                "DELETE FROM dm_reactions WHERE message_seq = ? AND login = ? AND emoji = ?", (seq, login, emoji)
            )
            if cur.rowcount == 0:
                conn.execute(
                    "INSERT INTO dm_reactions (message_seq, login, emoji, created_at) VALUES (?, ?, ?, ?)",
                    (seq, login, emoji, t),
                )
            rows = conn.execute(
                "SELECT ? AS message_id, login, emoji FROM dm_reactions WHERE message_seq = ? ORDER BY created_at",
                (msg_id, seq),
            ).fetchall()
        return _group_reactions(rows).get(msg_id, {})

    @staticmethod
    def _dm_mark_read(conn, conv_id: str, login: str, seq: int, t: int) -> int:
        cur = conn.execute(
            "INSERT INTO dm_reads (conversation_id, login, read_seq, read_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(conversation_id, login) DO UPDATE SET read_seq = excluded.read_seq, read_at = excluded.read_at "
            "WHERE excluded.read_seq > dm_reads.read_seq",
            (conv_id, login, seq, t),
        )
        return cur.rowcount

    def dm_set_read(self, conv_id: str, login: str, msg_id: str) -> bool:
        """Move `login`'s read pointer forward to msg_id (a live message in
        this conversation). Returns True if it moved."""
        t = now_ms()
        with self.tx() as conn:
            row = conn.execute(
                "SELECT seq FROM dm_messages WHERE id = ? AND conversation_id = ? AND expires_at > ?",
                (msg_id, conv_id, t),
            ).fetchone()
            if row is None:
                return False
            return self._dm_mark_read(conn, conv_id, login, row[0], t) > 0

    def dm_seen_upto(self, conv_id: str, reader: str) -> str | None:
        """Public id of the newest live message `reader` has read."""
        with self.tx() as conn:
            row = conn.execute(
                "SELECT m.id FROM dm_messages m WHERE m.conversation_id = ? AND m.expires_at > ? AND m.seq <= "
                "COALESCE((SELECT read_seq FROM dm_reads WHERE conversation_id = ? AND login = ?), 0) "
                "ORDER BY m.seq DESC LIMIT 1",
                (conv_id, now_ms(), conv_id, reader),
            ).fetchone()
        return row[0] if row else None

    def dm_message_conversation(self, msg_id: str) -> str | None:
        with self.tx() as conn:
            row = conn.execute("SELECT conversation_id FROM dm_messages WHERE id = ?", (msg_id,)).fetchone()
        return row[0] if row else None

    def dm_delete_message(self, msg_id: str) -> str | None:
        """Delete one DM (admin acting on a report). Returns its conversation."""
        with self.tx() as conn:
            row = conn.execute("SELECT conversation_id FROM dm_messages WHERE id = ?", (msg_id,)).fetchone()
            if row is None:
                return None
            conn.execute("DELETE FROM dm_messages WHERE id = ?", (msg_id,))
        self.dirty = True
        self.checkpoint()
        return row[0]

    # blocks

    def dm_block(self, blocker: str, blocked: str) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO dm_blocks (blocker, blocked, created_at) VALUES (?, ?, ?)",
                (blocker, blocked, now_ms()),
            )

    def dm_unblock(self, blocker: str, blocked: str) -> bool:
        with self.tx() as conn:
            return conn.execute(
                "DELETE FROM dm_blocks WHERE blocker = ? AND blocked = ?", (blocker, blocked)
            ).rowcount > 0

    def dm_block_state(self, me: str, other: str) -> tuple[bool, bool]:
        """(I blocked them, they blocked me)."""
        with self.tx() as conn:
            rows = conn.execute(
                "SELECT blocker FROM dm_blocks WHERE (blocker = ? AND blocked = ?) OR (blocker = ? AND blocked = ?)",
                (me, other, other, me),
            ).fetchall()
        blockers = {r[0] for r in rows}
        return me in blockers, other in blockers

    def dm_blocked_by(self, login: str) -> list[sqlite3.Row]:
        with self.tx() as conn:
            return conn.execute(
                "SELECT b.blocked AS login, u.display_name, u.nickname FROM dm_blocks b "
                "LEFT JOIN users u ON u.login = b.blocked WHERE b.blocker = ? ORDER BY b.created_at",
                (login,),
            ).fetchall()

    # reports

    def dm_add_report(self, reporter: str, msg: sqlite3.Row, lifetime_s: int) -> bool:
        t = now_ms()
        # The copy never outlives the reported message itself.
        expires = min(t + lifetime_s * 1000, msg["expires_at"])
        with self.tx() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO dm_reports (reporter, message_id, sender_login, body, message_created_at, "
                "created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (reporter, msg["id"], msg["author_login"], msg["body"], msg["created_at"], t, expires),
            )
            return cur.rowcount > 0

    def dm_clamp_reports(self, lifetime_s: int) -> None:
        """One-off fix for reports filed before Phase 6: cap each at its
        message's expiry (or created_at + lifetime if the message is gone)."""
        with self.tx() as conn:
            conn.execute(
                "UPDATE dm_reports SET expires_at = MIN(expires_at, COALESCE("
                "(SELECT m.expires_at FROM dm_messages m WHERE m.id = dm_reports.message_id), "
                "message_created_at + ?))",
                (lifetime_s * 1000,),
            )

    def dm_reports(self) -> list[sqlite3.Row]:
        with self.tx() as conn:
            return conn.execute(
                "SELECT r.*, su.display_name AS s_display_name, su.nickname AS s_nickname, "
                "ru.display_name AS r_display_name, ru.nickname AS r_nickname, "
                "EXISTS (SELECT 1 FROM dm_messages m WHERE m.id = r.message_id AND m.expires_at > ?) AS alive "
                "FROM dm_reports r LEFT JOIN users su ON su.login = r.sender_login "
                "LEFT JOIN users ru ON ru.login = r.reporter WHERE r.expires_at > ? ORDER BY r.id DESC",
                (now_ms(), now_ms()),
            ).fetchall()

    def dm_get_report(self, report_id: int) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute("SELECT * FROM dm_reports WHERE id = ?", (report_id,)).fetchone()

    def dm_delete_report(self, report_id: int) -> bool:
        with self.tx() as conn:
            deleted = conn.execute("DELETE FROM dm_reports WHERE id = ?", (report_id,)).rowcount > 0
        if deleted:
            self.dirty = True
            self.checkpoint()
        return deleted

    def dm_delete_expired(self) -> tuple[dict[str, list[str]], list[str], int]:
        """Real deletes of expired DMs, then of expired conversations that have
        no messages left (their reads cascade), then of expired reports.
        Returns ({conversation: [message ids]}, [conversation ids], report count)."""
        t = now_ms()
        with self.tx() as conn:
            gone: dict[str, list[str]] = {}
            for r in conn.execute("SELECT conversation_id, id FROM dm_messages WHERE expires_at <= ?", (t,)):
                gone.setdefault(r[0], []).append(r[1])
            if gone:
                conn.execute("DELETE FROM dm_messages WHERE expires_at <= ?", (t,))
            convs = [r[0] for r in conn.execute(
                "SELECT id FROM dm_conversations c WHERE expires_at <= ? "
                "AND NOT EXISTS (SELECT 1 FROM dm_messages m WHERE m.conversation_id = c.id)", (t,))]
            if convs:
                conn.execute(
                    "DELETE FROM dm_conversations WHERE expires_at <= ? "
                    "AND NOT EXISTS (SELECT 1 FROM dm_messages m WHERE m.conversation_id = dm_conversations.id)",
                    (t,),
                )
            reports = conn.execute("DELETE FROM dm_reports WHERE expires_at <= ?", (t,)).rowcount
        if gone or convs or reports:
            self.dirty = True
            self.checkpoint()
        return gone, convs, reports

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


    # ---- web push ----

    PUSH_TYPES = ("dm", "chat", "story")

    def push_add(self, login: str, endpoint: str, p256dh: str, auth: str) -> None:
        """Save a device's subscription. An endpoint belongs to exactly one
        login: re-subscribing a device (even as someone else) replaces it."""
        with self.tx() as conn:
            conn.execute("DELETE FROM push_subscriptions WHERE endpoint = ?", (endpoint,))
            conn.execute(
                "INSERT INTO push_subscriptions (login, endpoint, p256dh, auth, created_at) VALUES (?, ?, ?, ?, ?)",
                (login, endpoint, p256dh, auth, now_ms()),
            )

    def push_subscriptions_for(self, login: str) -> list[sqlite3.Row]:
        with self.tx() as conn:
            return conn.execute(
                "SELECT id, endpoint, p256dh, auth FROM push_subscriptions WHERE login = ?", (login,)
            ).fetchall()

    def push_has(self, login: str, endpoint: str) -> bool:
        with self.tx() as conn:
            return conn.execute(
                "SELECT 1 FROM push_subscriptions WHERE login = ? AND endpoint = ?", (login, endpoint)
            ).fetchone() is not None

    def push_delete_id(self, sub_id: int) -> bool:
        with self.tx() as conn:
            n = conn.execute("DELETE FROM push_subscriptions WHERE id = ?", (sub_id,)).rowcount
        if n:
            self.dirty = True
        return n > 0

    def push_delete_device(self, login: str, endpoint: str) -> bool:
        with self.tx() as conn:
            n = conn.execute(
                "DELETE FROM push_subscriptions WHERE login = ? AND endpoint = ?", (login, endpoint)
            ).rowcount
        if n:
            self.dirty = True
        return n > 0

    def push_delete_login(self, login: str) -> int:
        with self.tx() as conn:
            n = conn.execute("DELETE FROM push_subscriptions WHERE login = ?", (login,)).rowcount
            conn.execute("DELETE FROM push_prefs WHERE login = ?", (login,))
        if n:
            self.dirty = True
        return n

    def push_logins(self) -> list[str]:
        with self.tx() as conn:
            return [r[0] for r in conn.execute("SELECT DISTINCT login FROM push_subscriptions")]

    def push_prefs(self, login: str) -> dict[str, bool]:
        with self.tx() as conn:
            r = conn.execute("SELECT dm, chat, story FROM push_prefs WHERE login = ?", (login,)).fetchone()
        if r is None:
            return {"dm": True, "chat": False, "story": False}   # defaults
        return {"dm": bool(r["dm"]), "chat": bool(r["chat"]), "story": bool(r["story"])}

    def push_set_prefs(self, login: str, prefs: dict[str, bool]) -> dict[str, bool]:
        cur = self.push_prefs(login)
        cur.update({k: bool(v) for k, v in prefs.items() if k in self.PUSH_TYPES})
        with self.tx() as conn:
            conn.execute(
                "INSERT INTO push_prefs (login, dm, chat, story) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(login) DO UPDATE SET dm = excluded.dm, chat = excluded.chat, story = excluded.story",
                (login, int(cur["dm"]), int(cur["chat"]), int(cur["story"])),
            )
        return cur

def _group_votes(rows) -> dict:
    out: dict = {}
    for r in rows:
        out.setdefault(r["message_id"], {}).setdefault(r["choice"], []).append(r["login"])
    return out


def _group_reactions(rows) -> dict[int, dict[str, list[str]]]:
    out: dict[int, dict[str, list[str]]] = {}
    for r in rows:
        out.setdefault(r["message_id"], {}).setdefault(r["emoji"], []).append(r["login"])
    return out
