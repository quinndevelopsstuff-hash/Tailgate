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

SCHEMA_VERSION = 12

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
    ("dm_reports", "source", "ALTER TABLE dm_reports ADD COLUMN source TEXT NOT NULL DEFAULT 'dm'"),
    # E1: the copy of an encrypted DM came from the reporter's device, not the server
    ("dm_reports", "reporter_provided", "ALTER TABLE dm_reports ADD COLUMN reporter_provided INTEGER NOT NULL DEFAULT 0"),
    # E3: a reported encrypted attachment: the reporter's phone gives the key
    # to THAT ONE attachment; a hard link to its ciphertext lives in
    # <upload_dir>/reports/<att_storage>. All of it goes with the report row.
    ("dm_reports", "att_kind", "ALTER TABLE dm_reports ADD COLUMN att_kind TEXT"),
    ("dm_reports", "att_id", "ALTER TABLE dm_reports ADD COLUMN att_id TEXT"),
    ("dm_reports", "att_key", "ALTER TABLE dm_reports ADD COLUMN att_key TEXT"),
    ("dm_reports", "att_nonce", "ALTER TABLE dm_reports ADD COLUMN att_nonce TEXT"),
    ("dm_reports", "att_chunks", "ALTER TABLE dm_reports ADD COLUMN att_chunks INTEGER"),
    ("dm_reports", "att_size", "ALTER TABLE dm_reports ADD COLUMN att_size INTEGER"),
    ("dm_reports", "att_storage", "ALTER TABLE dm_reports ADD COLUMN att_storage TEXT"),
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

-- E2EE key directory (Phase E1): PUBLIC keys only, one row per device.
-- Keys are raw bytes, base64url. removed_at is set when a device is removed
-- (it then can't receive new messages, but its signature key still verifies
-- the messages it already sent until they expire; then the row is deleted).
CREATE TABLE IF NOT EXISTS devices (
    device_id   TEXT    PRIMARY KEY,
    login       TEXT    NOT NULL,
    x25519_pub  TEXT    NOT NULL,
    ed25519_pub TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    bundle_sig  TEXT    NOT NULL,
    last_seen   INTEGER NOT NULL,
    removed_at  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_devices_login ON devices(login);

-- Daily keys (Phase E3.5): signed, short-lived X25519 PUBLIC keys
-- ("prekeys"), each valid for one 24-hour window. Envelopes are wrapped to
-- the recipient device's CURRENT one; phones delete the private halves on a
-- schedule (forward secrecy). Rows go when their window ends (sweeper), or
-- when the device or its owner is removed.
CREATE TABLE IF NOT EXISTS prekeys (
    prekey_id   TEXT    PRIMARY KEY,
    device_id   TEXT    NOT NULL,
    x25519_pub  TEXT    NOT NULL,
    not_before  INTEGER NOT NULL,
    not_after   INTEGER NOT NULL,
    sig         TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prekeys_device ON prekeys(device_id, not_before);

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

-- Encrypted chat attachments being uploaded (Phase E3): ciphertext only,
-- in 1 MiB + 16-byte chunks, written in place at
-- <upload_dir>/chat/<storage_name>. A finished upload becomes an
-- `attachments` row in the same transaction as the message that names it
-- (and leaves this table). Unfinished or unattached ones are swept after an
-- hour. Counted toward the owner's files quota from the start.
CREATE TABLE IF NOT EXISTS att_uploads (
    id           TEXT    PRIMARY KEY,
    owner_login  TEXT    NOT NULL,
    scope        TEXT    NOT NULL,
    kind         TEXT    NOT NULL,
    storage_name TEXT    NOT NULL UNIQUE,
    size_bytes   INTEGER NOT NULL,
    chunks       INTEGER NOT NULL,
    created_at   INTEGER NOT NULL,
    finished_at  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_att_uploads_owner ON att_uploads(owner_login);
CREATE TABLE IF NOT EXISTS att_chunks (
    att_id TEXT    NOT NULL REFERENCES att_uploads(id) ON DELETE CASCADE,
    idx    INTEGER NOT NULL,
    PRIMARY KEY (att_id, idx)
);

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

-- Invite-only group chats (Phase 9). Groups persist; their messages expire.
CREATE TABLE IF NOT EXISTS groups (
    id          TEXT    PRIMARY KEY,
    name        TEXT    NOT NULL,
    emoji       TEXT    NOT NULL DEFAULT '',
    owner_login TEXT    NOT NULL,
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS group_members (
    group_id  TEXT    NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    login     TEXT    NOT NULL,
    joined_at INTEGER NOT NULL,
    muted     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id, login)
);
CREATE INDEX IF NOT EXISTS idx_group_members_login ON group_members(login);

CREATE TABLE IF NOT EXISTS group_invites (
    id            TEXT    PRIMARY KEY,
    group_id      TEXT    NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    inviter_login TEXT    NOT NULL,
    invitee_login TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    UNIQUE (group_id, invitee_login)
);
CREATE INDEX IF NOT EXISTS idx_group_invites_invitee ON group_invites(invitee_login);
CREATE INDEX IF NOT EXISTS idx_group_invites_expires ON group_invites(expires_at);

CREATE TABLE IF NOT EXISTS g_messages (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    id           TEXT    NOT NULL UNIQUE,
    group_id     TEXT    NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    author_login TEXT    NOT NULL,
    body         TEXT    NOT NULL,
    reply_to     TEXT,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    kind         TEXT    NOT NULL DEFAULT 'text',
    data         TEXT
);
CREATE INDEX IF NOT EXISTS idx_g_messages_group ON g_messages(group_id, seq);
CREATE INDEX IF NOT EXISTS idx_g_messages_expires ON g_messages(expires_at);

CREATE TABLE IF NOT EXISTS g_reactions (
    message_seq INTEGER NOT NULL REFERENCES g_messages(seq) ON DELETE CASCADE,
    login       TEXT    NOT NULL,
    emoji       TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (message_seq, login, emoji)
);

CREATE TABLE IF NOT EXISTS g_reads (
    group_id   TEXT    NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    login      TEXT    NOT NULL,
    read_seq   INTEGER NOT NULL,
    read_at    INTEGER NOT NULL,
    PRIMARY KEY (group_id, login)
);

CREATE TABLE IF NOT EXISTS g_msg_votes (
    message_seq INTEGER NOT NULL REFERENCES g_messages(seq) ON DELETE CASCADE,
    login       TEXT    NOT NULL,
    choice      TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (message_seq, login, choice)
);

-- Phase E2: votes and reactions are end-to-end encrypted. ONE envelope per
-- (message, person, kind), replaced when they change it. The server knows
-- who voted or reacted, never what.
CREATE TABLE IF NOT EXISTS g_enc_extras (
    message_seq INTEGER NOT NULL REFERENCES g_messages(seq) ON DELETE CASCADE,
    login       TEXT    NOT NULL,
    kind        TEXT    NOT NULL CHECK (kind IN ('vote', 'react')),
    envelope    TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (message_seq, login, kind)
);

CREATE TABLE IF NOT EXISTS dm_enc_extras (
    message_seq INTEGER NOT NULL REFERENCES dm_messages(seq) ON DELETE CASCADE,
    login       TEXT    NOT NULL,
    kind        TEXT    NOT NULL CHECK (kind IN ('vote', 'react')),
    envelope    TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (message_seq, login, kind)
);

CREATE TABLE IF NOT EXISTS push_prefs (
    login TEXT PRIMARY KEY,
    dm    INTEGER NOT NULL DEFAULT 1,
    chat  INTEGER NOT NULL DEFAULT 0,
    story INTEGER NOT NULL DEFAULT 0
);
"""

REPLY_SNIPPET = 140


class AttachmentClaimError(Exception):
    """A message named an encrypted upload it may not use (Phase E3)."""


def now_ms() -> int:
    return int(time.time() * 1000)


# Phase E4: Stories and the Files tab are end-to-end encrypted, each to an
# audience the poster chose. The server keeps only ciphertext (in
# <upload_dir>/chat/, uploaded like a chat attachment), the envelope that
# carries its key to the audience's devices, and the audience (logins).
# Created after the v12 migration, which drops the old plaintext tables.
SCHEMA_E4 = """
CREATE TABLE IF NOT EXISTS files (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_login  TEXT    NOT NULL,
    att_id       TEXT    NOT NULL UNIQUE,
    storage_name TEXT    NOT NULL UNIQUE,
    size_bytes   INTEGER NOT NULL,
    chunks       INTEGER NOT NULL,
    envelope     TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_expires ON files(expires_at);
CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_login);

CREATE TABLE IF NOT EXISTS file_audience (
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    login   TEXT    NOT NULL,
    PRIMARY KEY (file_id, login)
);
CREATE INDEX IF NOT EXISTS idx_file_audience_login ON file_audience(login);

CREATE TABLE IF NOT EXISTS stories (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_login  TEXT    NOT NULL,
    kind         TEXT    NOT NULL,
    att_id       TEXT    NOT NULL UNIQUE,
    storage_name TEXT    NOT NULL UNIQUE,
    size_bytes   INTEGER NOT NULL,
    chunks       INTEGER NOT NULL,
    envelope     TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_stories_expires ON stories(expires_at);
CREATE INDEX IF NOT EXISTS idx_stories_owner ON stories(owner_login);

CREATE TABLE IF NOT EXISTS story_audience (
    story_id INTEGER NOT NULL REFERENCES stories(id) ON DELETE CASCADE,
    login    TEXT    NOT NULL,
    PRIMARY KEY (story_id, login)
);
CREATE INDEX IF NOT EXISTS idx_story_audience_login ON story_audience(login);

CREATE TABLE IF NOT EXISTS story_views (
    story_id  INTEGER NOT NULL REFERENCES stories(id) ON DELETE CASCADE,
    login     TEXT    NOT NULL,
    viewed_at INTEGER NOT NULL,
    PRIMARY KEY (story_id, login)
);
"""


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
            if conn.execute("PRAGMA user_version").fetchone()[0] < 7:
                # Phase 9: the everyone room is gone. Its messages would expire
                # within a day anyway; delete them now (reactions, seen and votes
                # cascade). Their attachment rows are left for the upload sweeper,
                # which unlinks the files first and then drops the rows.
                if conn.execute("DELETE FROM messages").rowcount:
                    self.dirty = True
                conn.execute("DELETE FROM viewonce_opens WHERE scope = 'main'")
            if conn.execute("PRAGMA user_version").fetchone()[0] < 8:
                # Phase E1: DM text is end-to-end encrypted from now on. Old
                # plaintext DM texts are deleted (reactions and seen cascade).
                # Polls, plans, dice, attachments and call log lines stay.
                if conn.execute("DELETE FROM dm_messages WHERE kind = 'text'").rowcount:
                    self.dirty = True
            if conn.execute("PRAGMA user_version").fetchone()[0] < 9:
                # Phase E2: group text, polls and plans (groups and DMs), votes
                # and reactions are end-to-end encrypted from now on. The old
                # plaintext ones are deleted. Dice, attachments, system lines
                # and E1's encrypted DM text stay.
                n = conn.execute("DELETE FROM g_messages WHERE kind IN ('text', 'poll', 'plan')").rowcount
                n += conn.execute("DELETE FROM dm_messages WHERE kind IN ('text', 'poll', 'plan')").rowcount
                for table in ("g_reactions", "g_msg_votes", "dm_reactions", "dm_msg_votes"):
                    n += conn.execute(f"DELETE FROM {table}").rowcount
                if n:
                    self.dirty = True
            if conn.execute("PRAGMA user_version").fetchone()[0] < 10:
                # Phase E3: chat attachments are end-to-end encrypted from now
                # on. The old plaintext photos, videos, files, voice messages,
                # doodles and view-once photos are deleted, in groups and DMs.
                # Their attachment rows are left for the upload sweeper, which
                # unlinks the files first and then drops the rows. Stories
                # and the Files tab aren't touched.
                kinds = "('photo', 'video', 'file', 'voice', 'doodle', 'viewonce')"
                n = conn.execute(f"DELETE FROM g_messages WHERE kind IN {kinds}").rowcount
                n += conn.execute(f"DELETE FROM dm_messages WHERE kind IN {kinds}").rowcount
                if n:
                    self.dirty = True
            if conn.execute("PRAGMA user_version").fetchone()[0] < 12:
                # Phase E4: Stories and the Files tab are end-to-end encrypted
                # to a chosen audience from now on. The old plaintext ones are
                # wiped: their rows here (views go with them), their files on
                # disk by the upload sweeper at startup (nothing refers to
                # them any more).
                n = 0
                for table in ("story_views", "stories", "files"):
                    if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone():
                        n += conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                        conn.execute(f"DROP TABLE {table}")
                if n:
                    self.dirty = True
            conn.executescript(SCHEMA_E4)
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
        if a.get("claim"):
            # Phase E3: an encrypted upload becomes this message's attachment,
            # in the same transaction: it must be the author's, finished, for
            # THIS group/DM, and not attached to anything yet (claiming
            # deletes the upload row, so it can't be claimed twice).
            up = conn.execute("SELECT * FROM att_uploads WHERE id = ? AND owner_login = ? AND scope = ? "
                              "AND finished_at IS NOT NULL", (a["id"], owner, scope)).fetchone()
            if up is None:
                raise AttachmentClaimError("bad_attachment")
            conn.execute("DELETE FROM att_uploads WHERE id = ?", (a["id"],))
            conn.execute(
                "INSERT INTO attachments (id, scope, message_key, owner_login, kind, storage_name, mime, original_name, "
                "size_bytes, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, 'application/octet-stream', '', ?, ?, ?)",
                (up["id"], scope, key, owner, up["kind"], up["storage_name"], up["size_bytes"], t, expires),
            )
            return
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
                             "UNION ALL SELECT MIN(expires_at) FROM dm_messages "
                             "UNION ALL SELECT MIN(expires_at) FROM g_messages "
                             "UNION ALL SELECT MIN(expires_at) FROM group_invites)").fetchone()
        return r[0] if r else None

    def has_short_fuse(self) -> bool:
        t = now_ms()
        with self.tx() as conn:
            return conn.execute(
                "SELECT EXISTS(SELECT 1 FROM messages WHERE data LIKE '{\"fuse\":%' AND expires_at > ?) "
                "OR EXISTS(SELECT 1 FROM dm_messages WHERE data LIKE '{\"fuse\":%' AND expires_at > ?) "
                "OR EXISTS(SELECT 1 FROM g_messages WHERE data LIKE '{\"fuse\":%' AND expires_at > ?)",
                (t, t, t)).fetchone()[0] == 1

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

    _USAGE = ("SELECT (SELECT COALESCE(SUM(size_bytes), 0) FROM files WHERE owner_login = ? AND expires_at > ?) "
              "+ (SELECT COALESCE(SUM(size_bytes), 0) FROM attachments WHERE owner_login = ? AND expires_at > ?) "
              "+ (SELECT COALESCE(SUM(size_bytes), 0) FROM att_uploads WHERE owner_login = ? AND scope != 'story')")
    _STORY_USAGE = ("SELECT (SELECT COALESCE(SUM(size_bytes), 0) FROM stories WHERE owner_login = ? AND expires_at > ?) "
                    "+ (SELECT COALESCE(SUM(size_bytes), 0) FROM att_uploads WHERE owner_login = ? AND scope = 'story')")

    def file_usage(self, login: str) -> int:
        """Bytes counted toward the files quota: the Files tab, chat
        attachments, and encrypted uploads still in progress (stories have
        their own quota)."""
        t = now_ms()
        with self.tx() as conn:
            return conn.execute(self._USAGE, (login, t, login, t, login)).fetchone()[0]

    # ---- encrypted attachment uploads (Phase E3) ----------------------------

    def att_start(self, att_id: str, owner: str, scope: str, kind: str, storage_name: str, size: int,
                  chunks: int, quota: int, max_pending: int) -> str | None:
        """Reserve an upload: the quota (with everything else this person
        holds) and the number of uploads in flight are checked and the row is
        written in ONE transaction, so parallel starts can't overshoot.
        Returns an error code or None."""
        t = now_ms()
        with self.tx() as conn:
            if conn.execute("SELECT COUNT(*) FROM att_uploads WHERE owner_login = ?", (owner,)).fetchone()[0] >= max_pending:
                return "too_many_uploads"
            used = (conn.execute(self._STORY_USAGE, (owner, t, owner)) if scope == "story"
                    else conn.execute(self._USAGE, (owner, t, owner, t, owner))).fetchone()[0]
            if used + size > quota:
                return "quota"
            conn.execute("INSERT INTO att_uploads (id, owner_login, scope, kind, storage_name, size_bytes, chunks, "
                         "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                         (att_id, owner, scope, kind, storage_name, size, chunks, t))
        return None

    def att_get(self, att_id: str) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute("SELECT * FROM att_uploads WHERE id = ?", (att_id,)).fetchone()

    def att_chunk_done(self, att_id: str, idx: int) -> None:
        with self.tx() as conn:
            conn.execute("INSERT OR IGNORE INTO att_chunks (att_id, idx) VALUES (?, ?)", (att_id, idx))

    def att_finish(self, att_id: str) -> bool:
        """Mark finished if every chunk arrived. False otherwise."""
        with self.tx() as conn:
            up = conn.execute("SELECT chunks, finished_at FROM att_uploads WHERE id = ?", (att_id,)).fetchone()
            if up is None:
                return False
            got = conn.execute("SELECT COUNT(*) FROM att_chunks WHERE att_id = ?", (att_id,)).fetchone()[0]
            if got != up["chunks"]:
                return False
            if up["finished_at"] is None:
                conn.execute("UPDATE att_uploads SET finished_at = ? WHERE id = ?", (now_ms(), att_id))
                conn.execute("DELETE FROM att_chunks WHERE att_id = ?", (att_id,))
        return True

    def att_stale(self, older_than_ms: int) -> list[sqlite3.Row]:
        """Uploads started more than `older_than_ms` ago that never became an
        attachment (unfinished, or finished but never sent)."""
        with self.tx() as conn:
            return conn.execute("SELECT id, storage_name FROM att_uploads WHERE created_at <= ?",
                                (now_ms() - older_than_ms,)).fetchall()

    def att_delete(self, ids: list[str]) -> None:
        if not ids:
            return
        with self.tx() as conn:
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                conn.execute(f"DELETE FROM att_uploads WHERE id IN ({','.join('?' * len(chunk))})", chunk)
        self.dirty = True

    def att_upload_names(self) -> set[str]:
        with self.tx() as conn:
            return {r[0] for r in conn.execute("SELECT storage_name FROM att_uploads")}

    def report_att_names(self) -> set[str]:
        with self.tx() as conn:
            return {r[0] for r in conn.execute("SELECT att_storage FROM dm_reports WHERE att_storage IS NOT NULL")}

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
                "OR (a.scope LIKE 'g:%' AND NOT EXISTS (SELECT 1 FROM g_messages x WHERE x.id = a.message_key)) "
                "OR (a.scope != 'main' AND a.scope NOT LIKE 'g:%' "
                "    AND NOT EXISTS (SELECT 1 FROM dm_messages d WHERE d.id = a.message_key))",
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
                "OR (scope LIKE 'g:%' AND NOT EXISTS (SELECT 1 FROM g_messages x WHERE x.id = message_key)) "
                "OR (scope != 'main' AND scope NOT LIKE 'g:%' "
                "    AND NOT EXISTS (SELECT 1 FROM dm_messages d WHERE d.id = message_key))")

    def all_attachment_names(self) -> set[str]:
        with self.tx() as conn:
            return {r[0] for r in conn.execute("SELECT storage_name FROM attachments")}

    # ---- Files tab and Stories (Phase E4): encrypted, with an audience ------

    _FILE_SELECT = (
        "SELECT f.id, f.owner_login, f.att_id, f.storage_name, f.size_bytes, f.chunks, f.envelope, "
        "f.created_at, f.expires_at, u.display_name, u.nickname "
        "FROM files f LEFT JOIN users u ON u.login = f.owner_login "
    )
    _STORY_SELECT = (
        "SELECT s.id, s.owner_login, s.kind, s.att_id, s.storage_name, s.size_bytes, s.chunks, s.envelope, "
        "s.created_at, s.expires_at, u.display_name, u.nickname, "
        "(SELECT COUNT(*) FROM story_views v WHERE v.story_id = s.id) AS view_count "
        "FROM stories s LEFT JOIN users u ON u.login = s.owner_login "
    )
    _AUD = {"files": ("file_audience", "file_id", "f"), "stories": ("story_audience", "story_id", "s")}

    def add_shared(self, table: str, owner: str, att_id: str, envelope: str, audience: list[str],
                   lifetime_s: int, video_limit: int | None = None) -> tuple[sqlite3.Row | None, str | None]:
        """Turn a finished encrypted upload (scope "file" or "story") into a
        Files-tab file or a story, with its envelope and audience, in ONE
        transaction: the upload must still be the owner's, finished and of
        the right scope; a video story must still fit the daily limit.
        Returns (row, None) or (None, error code)."""
        assert table in self._AUD
        aud_table, col, alias = self._AUD[table]
        scope = "file" if table == "files" else "story"
        t = now_ms()
        with self.tx() as conn:
            up = conn.execute("SELECT * FROM att_uploads WHERE id = ?", (att_id,)).fetchone()
            if up is None or up["owner_login"] != owner or up["scope"] != scope:
                return None, "bad_attachment"
            if up["finished_at"] is None:
                return None, "not_finished"
            if table == "stories" and up["kind"] == "video" and video_limit is not None:
                n = conn.execute("SELECT COUNT(*) FROM upload_events WHERE login = ? AND kind = 'story_video' "
                                 "AND created_at > ?", (owner, t - 24 * 3600 * 1000)).fetchone()[0]
                if n >= video_limit:
                    return None, "video_limit"
            conn.execute("DELETE FROM att_uploads WHERE id = ?", (att_id,))
            if table == "files":
                cur = conn.execute(
                    "INSERT INTO files (owner_login, att_id, storage_name, size_bytes, chunks, envelope, created_at, "
                    "expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (owner, att_id, up["storage_name"], up["size_bytes"], up["chunks"], envelope, t, t + lifetime_s * 1000))
            else:
                cur = conn.execute(
                    "INSERT INTO stories (owner_login, kind, att_id, storage_name, size_bytes, chunks, envelope, "
                    "created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (owner, up["kind"], att_id, up["storage_name"], up["size_bytes"], up["chunks"], envelope, t,
                     t + lifetime_s * 1000))
                if up["kind"] == "video":
                    conn.execute("INSERT INTO upload_events (login, kind, created_at) VALUES (?, 'story_video', ?)", (owner, t))
            conn.executemany(f"INSERT INTO {aud_table} ({col}, login) VALUES (?, ?)",
                             [(cur.lastrowid, lg) for lg in audience])
            sel = self._FILE_SELECT if table == "files" else self._STORY_SELECT
            return conn.execute(sel + f"WHERE {alias}.id = ?", (cur.lastrowid,)).fetchone(), None

    def _visible(self, table: str) -> str:
        aud_table, col, alias = self._AUD[table]
        return (f"({alias}.owner_login = ? OR EXISTS (SELECT 1 FROM {aud_table} a WHERE a.{col} = {alias}.id "
                f"AND a.login = ?))")

    def list_files(self, login: str | None = None) -> list[sqlite3.Row]:
        """Unexpired files; with login, only the ones they posted or are in
        the audience of. (Blocks are checked by the caller.)"""
        with self.tx() as conn:
            if login is None:
                return conn.execute(self._FILE_SELECT + "WHERE f.expires_at > ? ORDER BY f.id DESC", (now_ms(),)).fetchall()
            return conn.execute(self._FILE_SELECT + "WHERE f.expires_at > ? AND " + self._visible("files")
                                + " ORDER BY f.id DESC", (now_ms(), login, login)).fetchall()

    def get_file(self, file_id: int) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute(self._FILE_SELECT + "WHERE f.id = ? AND f.expires_at > ?", (file_id, now_ms())).fetchone()

    def audience(self, table: str, item_id: int) -> set[str]:
        assert table in self._AUD
        aud_table, col, _ = self._AUD[table]
        with self.tx() as conn:
            return {r[0] for r in conn.execute(f"SELECT login FROM {aud_table} WHERE {col} = ?", (item_id,))}

    def audiences(self, table: str, ids: list[int]) -> dict[int, set[str]]:
        """{id: owner + audience} for removal notices."""
        assert table in self._AUD
        aud_table, col, _ = self._AUD[table]
        out: dict[int, set[str]] = {}
        if not ids:
            return out
        with self.tx() as conn:
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                q = ",".join("?" * len(chunk))
                for r in conn.execute(f"SELECT id, owner_login FROM {table} WHERE id IN ({q})", chunk):
                    out.setdefault(r[0], set()).add(r[1])
                for r in conn.execute(f"SELECT {col}, login FROM {aud_table} WHERE {col} IN ({q})", chunk):
                    out.setdefault(r[0], set()).add(r[1])
        return out

    def story_usage(self, login: str) -> int:
        """Bytes counted toward the story quota, uploads in progress included."""
        with self.tx() as conn:
            return conn.execute(self._STORY_USAGE, (login, now_ms(), login)).fetchone()[0]

    def videos_last_24h(self, login: str) -> int:
        with self.tx() as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM upload_events WHERE login = ? AND kind = 'story_video' AND created_at > ?",
                (login, now_ms() - 24 * 3600 * 1000),
            ).fetchone()[0]

    def list_stories(self, login: str | None = None) -> list[sqlite3.Row]:
        with self.tx() as conn:
            if login is None:
                return conn.execute(self._STORY_SELECT + "WHERE s.expires_at > ? ORDER BY s.id", (now_ms(),)).fetchall()
            return conn.execute(self._STORY_SELECT + "WHERE s.expires_at > ? AND " + self._visible("stories")
                                + " ORDER BY s.id", (now_ms(), login, login)).fetchall()

    def get_story(self, story_id: int) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute(self._STORY_SELECT + "WHERE s.id = ? AND s.expires_at > ?", (story_id, now_ms())).fetchone()

    def stories_seen_by(self, login: str) -> set[int]:
        with self.tx() as conn:
            return {r[0] for r in conn.execute("SELECT story_id FROM story_views WHERE login = ?", (login,))}

    def add_story_view(self, story_id: int, login: str) -> bool:
        """Record a view. Returns True if it's a new viewer. The caller
        checked that login is in the story's audience."""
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
                "m.id AS last_id, CASE WHEN m.kind = 'enc' THEN m.body ELSE substr(m.body, 1, 121) END AS last_body, "
                "m.author_login AS last_author, "
                "m.kind AS last_kind, m.data AS last_data, m.created_at AS last_created, m.expires_at AS last_expires, "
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
                       attachment: dict | None = None, read_by: tuple[str, ...] = ()) -> sqlite3.Row | None:
        """Insert a DM. Returns None if reply_to isn't a live message in the
        SAME conversation. The author's read pointer moves to the new message
        (and those of read_by: a call log line both people already saw)."""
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
            for lg in {author, *read_by}:
                self._dm_mark_read(conn, conv_id, lg, seq, t)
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

    def dm_put_extra(self, conv_id: str, msg_id: str, login: str, kind: str, envelope: str,
                     check) -> tuple[sqlite3.Row | None, str | None]:
        return self._put_extra("dm_messages", "conversation_id", "dm_enc_extras", conv_id, msg_id, login, kind,
                               envelope, check, 0)

    def dm_extras_for(self, conv_id: str) -> dict[str, dict[str, list]]:
        return self._extras_for("dm_messages", "conversation_id", "dm_enc_extras", conv_id, 0)

    # table and column names below are fixed strings from this file, never input
    def _put_extra(self, msgs: str, chat_col: str, table: str, chat_id: str, msg_id: str, login: str, kind: str,
                   envelope: str, check, since: int) -> tuple[sqlite3.Row | None, str | None]:
        assert kind in ("vote", "react")
        t = now_ms()
        with self.tx() as conn:
            row = conn.execute(f"SELECT seq, id, kind, data, author_login, created_at FROM {msgs} "
                               f"WHERE id = ? AND {chat_col} = ? AND expires_at > ? AND created_at >= ?",
                               (msg_id, chat_id, t, since)).fetchone()
            if row is None:
                return None, "not_found"
            err = check(row)
            if err:
                return None, err
            conn.execute(f"INSERT INTO {table} (message_seq, login, kind, envelope, created_at) VALUES (?, ?, ?, ?, ?) "
                         "ON CONFLICT (message_seq, login, kind) DO UPDATE SET envelope = excluded.envelope, "
                         "created_at = excluded.created_at", (row["seq"], login, kind, envelope, t))
            self.dirty = True   # the replaced envelope is gone
            return row, None

    def _extras_for(self, msgs: str, chat_col: str, table: str, chat_id: str, since: int) -> dict[str, dict[str, list]]:
        with self.tx() as conn:
            rows = conn.execute(
                f"SELECT m.id AS message_id, x.login, x.kind, x.envelope FROM {table} x "
                f"JOIN {msgs} m ON m.seq = x.message_seq "
                f"WHERE m.{chat_col} = ? AND m.expires_at > ? AND m.created_at >= ? ORDER BY x.created_at",
                (chat_id, now_ms(), since)).fetchall()
        out: dict[str, dict[str, list]] = {}
        for r in rows:
            out.setdefault(r["message_id"], {"vote": [], "react": []})[r["kind"]].append((r["login"], r["envelope"]))
        return out

    def dm_set_message_data(self, conv_id: str, msg_id: str, data: str) -> None:
        with self.tx() as conn:
            conn.execute("UPDATE dm_messages SET data = ? WHERE id = ? AND conversation_id = ?", (data, msg_id, conv_id))

    def dm_toggle_reaction(self, conv_id: str, msg_id: str, login: str, emoji: str) -> dict[str, list[str]] | None:
        t = now_ms()
        with self.tx() as conn:
            row = conn.execute(
                "SELECT seq FROM dm_messages WHERE id = ? AND conversation_id = ? AND expires_at > ? "
                "AND kind != 'system'",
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

    # ---- E2EE key directory (public keys only) ------------------------------

    def dev_get(self, device_id: str) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()

    def dev_register(self, login: str, device_id: str, x25519_pub: str, ed25519_pub: str, created_at: int,
                     bundle_sig: str, max_devices: int) -> tuple[str | None, bool]:
        """Returns (error code or None, newly added?). Re-registering the
        same bundle just updates last_seen."""
        t = now_ms()
        with self.tx() as conn:
            row = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
            if row is not None:
                if row["login"] != login or row["x25519_pub"] != x25519_pub or row["ed25519_pub"] != ed25519_pub:
                    return "conflict", False
                if row["removed_at"] is not None:
                    return "device_removed", False
                conn.execute("UPDATE devices SET last_seen = ? WHERE device_id = ?", (t, device_id))
                return None, False
            active = conn.execute("SELECT COUNT(*) FROM devices WHERE login = ? AND removed_at IS NULL",
                                  (login,)).fetchone()[0]
            if active >= max_devices:
                return "too_many_devices", False
            conn.execute(
                "INSERT INTO devices (device_id, login, x25519_pub, ed25519_pub, created_at, bundle_sig, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)", (device_id, login, x25519_pub, ed25519_pub, created_at, bundle_sig, t))
            return None, True

    def dev_list(self, login: str) -> list[sqlite3.Row]:
        """A login's ACTIVE devices, oldest first."""
        with self.tx() as conn:
            return conn.execute("SELECT * FROM devices WHERE login = ? AND removed_at IS NULL ORDER BY created_at, device_id",
                                (login,)).fetchall()

    def dev_owners(self, device_ids) -> dict[str, str]:
        """{device_id: login} for the ids that exist (active or removed)."""
        ids = list(device_ids)[:500]
        if not ids:
            return {}
        q = ",".join("?" * len(ids))
        with self.tx() as conn:
            return {r[0]: r[1] for r in conn.execute(
                f"SELECT device_id, login FROM devices WHERE device_id IN ({q})", ids)}

    def dev_for(self, logins) -> list[sqlite3.Row]:
        """Every device (active and removed-but-not-yet-expired) of these logins."""
        logins = list(logins)
        if not logins:
            return []
        q = ",".join("?" * len(logins))
        with self.tx() as conn:
            return conn.execute(f"SELECT * FROM devices WHERE login IN ({q}) ORDER BY login, created_at, device_id",
                                logins).fetchall()

    def dev_remove(self, login: str, device_id: str) -> bool:
        """Marks the device removed and deletes its daily keys (it can't
        receive anything new)."""
        with self.tx() as conn:
            ok = conn.execute("UPDATE devices SET removed_at = ? WHERE device_id = ? AND login = ? AND removed_at IS NULL",
                              (now_ms(), device_id, login)).rowcount > 0
            if ok:
                conn.execute("DELETE FROM prekeys WHERE device_id = ?", (device_id,))
            return ok

    def dev_delete_login(self, login: str) -> int:
        """Allowlist removal: every device row of that person, and their
        daily keys, gone."""
        with self.tx() as conn:
            conn.execute("DELETE FROM prekeys WHERE device_id IN (SELECT device_id FROM devices WHERE login = ?)", (login,))
            n = conn.execute("DELETE FROM devices WHERE login = ?", (login,)).rowcount
        if n:
            self.dirty = True
        return n

    def dev_logins(self) -> set[str]:
        with self.tx() as conn:
            return {r[0] for r in conn.execute("SELECT DISTINCT login FROM devices")}

    # ---- daily keys (Phase E3.5) ----
    def pk_add(self, device_id: str, rows: list[dict], now: int, max_unexpired: int, max_overlap_ms: int) -> str | None:
        """Stores a device's new daily keys, all or nothing. A key already
        stored with exactly the same fields is skipped (uploads are retried).
        Refused: a prekey_id that exists with other fields ("conflict"),
        windows overlapping another of this device's keys by more than
        max_overlap_ms ("overlap"), or more than max_unexpired keys whose
        window hasn't ended ("too_many_prekeys"). Returns an error or None."""
        with self.tx() as conn:
            have = [dict(r) for r in conn.execute(
                "SELECT * FROM prekeys WHERE device_id = ? AND not_after > ?", (device_id, now))]
            new = []
            for r in rows:
                old = conn.execute("SELECT * FROM prekeys WHERE prekey_id = ?", (r["prekey_id"],)).fetchone()
                if old is not None:
                    if any(old[k] != r[k] for k in ("device_id", "x25519_pub", "not_before", "not_after", "sig")):
                        return "conflict"
                    continue
                if any(n["prekey_id"] == r["prekey_id"] for n in new):
                    return "conflict"
                new.append(r)
            for i, a in enumerate(new):
                for b in have + new[:i]:
                    if min(a["not_after"], b["not_after"]) - max(a["not_before"], b["not_before"]) > max_overlap_ms:
                        return "overlap"
            if len(have) + len(new) > max_unexpired:
                return "too_many_prekeys"
            for r in new:
                conn.execute("INSERT INTO prekeys (prekey_id, device_id, x25519_pub, not_before, not_after, sig) "
                             "VALUES (?, ?, ?, ?, ?, ?)",
                             (r["prekey_id"], device_id, r["x25519_pub"], r["not_before"], r["not_after"], r["sig"]))
            return None

    def pk_current(self, device_ids, now: int) -> dict[str, sqlite3.Row]:
        """{device_id: its CURRENT daily key} (not_before <= now < not_after;
        if two windows overlap by a few minutes, the newer one), for the
        devices that have one."""
        ids = list(device_ids)[:500]
        if not ids:
            return {}
        q = ",".join("?" * len(ids))
        out = {}
        with self.tx() as conn:
            for r in conn.execute(f"SELECT * FROM prekeys WHERE device_id IN ({q}) AND not_before <= ? AND not_after > ? "
                                  "ORDER BY not_before, prekey_id", ids + [now, now]):
                out[r["device_id"]] = r   # the latest not_before wins
        return out

    def pk_get(self, prekey_id: str) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute("SELECT * FROM prekeys WHERE prekey_id = ?", (prekey_id,)).fetchone()

    def pk_list(self, device_id: str) -> list[sqlite3.Row]:
        with self.tx() as conn:
            return conn.execute("SELECT * FROM prekeys WHERE device_id = ? ORDER BY not_before", (device_id,)).fetchall()

    def pk_purge_expired(self, now: int) -> int:
        """Public daily keys whose window has ended aren't needed any more."""
        with self.tx() as conn:
            n = conn.execute("DELETE FROM prekeys WHERE not_after <= ?", (now,)).rowcount
            # and any left behind by a device row that's gone
            n += conn.execute("DELETE FROM prekeys WHERE device_id NOT IN "
                              "(SELECT device_id FROM devices WHERE removed_at IS NULL)").rowcount
        if n:
            self.dirty = True
        return n

    def dev_purge_removed(self, older_than_ms: int) -> int:
        """Removed devices are kept only while messages they signed can exist."""
        with self.tx() as conn:
            n = conn.execute("DELETE FROM devices WHERE removed_at IS NOT NULL AND removed_at < ?",
                             (older_than_ms,)).rowcount
        if n:
            self.dirty = True
        return n

    def dm_add_report(self, reporter: str, msg: sqlite3.Row, lifetime_s: int, source: str = "dm",
                      provided_body: str | None = None, att: dict | None = None) -> bool:
        """source: 'dm' or 'group'. Either way only this one message is copied.
        provided_body: an encrypted DM's text as decrypted and sent by the
        REPORTER's device (the server can't read it); stored marked as such.
        att: for an encrypted attachment, {kind, id, key, nonce, chunks, size,
        storage}: the key to THIS ONE attachment, from the reporter's phone."""
        assert source in ("dm", "group")
        t = now_ms()
        # The copy never outlives the reported message itself.
        expires = min(t + lifetime_s * 1000, msg["expires_at"])
        a = att or {}
        with self.tx() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO dm_reports (reporter, message_id, sender_login, body, message_created_at, "
                "created_at, expires_at, source, reporter_provided, att_kind, att_id, att_key, att_nonce, att_chunks, "
                "att_size, att_storage) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (reporter, msg["id"], msg["author_login"], msg["body"] if provided_body is None else provided_body,
                 msg["created_at"], t, expires, source, 0 if provided_body is None else 1,
                 a.get("kind"), a.get("id"), a.get("key"), a.get("nonce"), a.get("chunks"), a.get("size"),
                 a.get("storage")),
            )
            return cur.rowcount > 0

    def dm_clamp_reports(self, lifetime_s: int) -> None:
        """One-off fix for reports filed before Phase 6: cap each at its
        message's expiry (or created_at + lifetime if the message is gone)."""
        with self.tx() as conn:
            conn.execute(
                "UPDATE dm_reports SET expires_at = MIN(expires_at, COALESCE("
                "(SELECT m.expires_at FROM dm_messages m WHERE m.id = dm_reports.message_id), "
                "(SELECT m.expires_at FROM g_messages m WHERE m.id = dm_reports.message_id), "
                "message_created_at + ?))",
                (lifetime_s * 1000,),
            )

    def dm_reports(self) -> list[sqlite3.Row]:
        with self.tx() as conn:
            return conn.execute(
                "SELECT r.*, su.display_name AS s_display_name, su.nickname AS s_nickname, "
                "ru.display_name AS r_display_name, ru.nickname AS r_nickname, "
                "CASE WHEN r.source = 'group' "
                "     THEN EXISTS (SELECT 1 FROM g_messages m WHERE m.id = r.message_id AND m.expires_at > ?) "
                "     ELSE EXISTS (SELECT 1 FROM dm_messages m WHERE m.id = r.message_id AND m.expires_at > ?) END AS alive "
                "FROM dm_reports r LEFT JOIN users su ON su.login = r.sender_login "
                "LEFT JOIN users ru ON ru.login = r.reporter WHERE r.expires_at > ? ORDER BY r.id DESC",
                (now_ms(), now_ms(), now_ms()),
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

    # ---- groups (Phase 9) ------------------------------------------------------
    # Like the DM section: nothing here checks WHO is asking. groups.py proves
    # current membership (g_member) before calling any of these, and every
    # message lookup is scoped to its group, so an id from one group is
    # useless in another.

    _G_SELECT = (
        "SELECT m.seq, m.id, m.group_id, m.author_login, m.body, m.reply_to, m.created_at, m.expires_at, "
        "m.kind, m.data, u.display_name, u.nickname, "
        f"o.id AS r_id, substr(o.body, 1, {REPLY_SNIPPET + 1}) AS r_body, o.author_login AS r_author, "
        "o.expires_at AS r_expires, ou.display_name AS r_display_name, ou.nickname AS r_nickname "
        "FROM g_messages m "
        "LEFT JOIN users u ON u.login = m.author_login "
        "LEFT JOIN g_messages o ON o.id = m.reply_to AND o.group_id = m.group_id "
        "LEFT JOIN users ou ON ou.login = o.author_login "
    )

    @staticmethod
    def _g_count_for(conn, login: str) -> int:
        return conn.execute("SELECT COUNT(*) FROM group_members WHERE login = ?", (login,)).fetchone()[0]

    @staticmethod
    def _g_size(conn, group_id: str) -> int:
        return conn.execute("SELECT COUNT(*) FROM group_members WHERE group_id = ?", (group_id,)).fetchone()[0]

    def g_create(self, owner: str, name: str, emoji: str, max_groups: int) -> tuple[sqlite3.Row | None, str | None]:
        t = now_ms()
        with self.tx() as conn:
            if self._g_count_for(conn, owner) >= max_groups:
                return None, "too_many_groups"
            gid = secrets.token_urlsafe(18)
            conn.execute("INSERT INTO groups (id, name, emoji, owner_login, created_at) VALUES (?, ?, ?, ?, ?)",
                         (gid, name, emoji, owner, t))
            conn.execute("INSERT INTO group_members (group_id, login, joined_at) VALUES (?, ?, ?)", (gid, owner, t))
            return conn.execute("SELECT * FROM groups WHERE id = ?", (gid,)).fetchone(), None

    def g_get(self, group_id: str) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()

    def g_member(self, group_id: str, login: str) -> sqlite3.Row | None:
        """The membership row, or None. THE membership check."""
        with self.tx() as conn:
            return conn.execute("SELECT * FROM group_members WHERE group_id = ? AND login = ?",
                                (group_id, login)).fetchone()

    def g_members(self, group_id: str) -> list[sqlite3.Row]:
        """Longest-standing first."""
        with self.tx() as conn:
            return conn.execute(
                "SELECT gm.login, gm.joined_at, gm.muted, u.display_name, u.nickname FROM group_members gm "
                "LEFT JOIN users u ON u.login = gm.login WHERE gm.group_id = ? ORDER BY gm.joined_at, gm.rowid",
                (group_id,)).fetchall()

    def g_member_logins(self, group_id: str) -> list[str]:
        return [r["login"] for r in self.g_members(group_id)]

    def g_groups_of(self, login: str) -> list[str]:
        with self.tx() as conn:
            return [r[0] for r in conn.execute("SELECT group_id FROM group_members WHERE login = ?", (login,))]

    def g_all_member_logins(self) -> set[str]:
        with self.tx() as conn:
            return {r[0] for r in conn.execute("SELECT DISTINCT login FROM group_members")}

    def g_list(self, login: str) -> list[sqlite3.Row]:
        """The login's groups, latest activity first, with the last live
        message and whether there's anything unread."""
        t = now_ms()
        with self.tx() as conn:
            return conn.execute(
                "SELECT g.id, g.name, g.emoji, g.owner_login, gm.joined_at, gm.muted, "
                "(SELECT COUNT(*) FROM group_members x WHERE x.group_id = g.id) AS members, "
                "m.id AS last_id, CASE WHEN m.kind = 'enc' THEN m.body ELSE substr(m.body, 1, 121) END AS last_body, "
                "m.author_login AS last_author, "
                "m.kind AS last_kind, m.data AS last_data, m.created_at AS last_created, m.expires_at AS last_expires, "
                "EXISTS (SELECT 1 FROM g_messages x WHERE x.group_id = g.id AND x.expires_at > ? "
                "        AND x.created_at >= gm.joined_at "
                "        AND x.author_login != ? AND x.kind != 'system' AND x.seq > COALESCE("
                "        (SELECT r.read_seq FROM g_reads r WHERE r.group_id = g.id AND r.login = ?), 0)) AS unread, "
                "COALESCE(m.created_at, MAX(gm.joined_at, g.created_at)) AS activity "
                "FROM group_members gm JOIN groups g ON g.id = gm.group_id "
                "LEFT JOIN g_messages m ON m.seq = (SELECT MAX(y.seq) FROM g_messages y "
                "                                   WHERE y.group_id = g.id AND y.expires_at > ? "
                "                                   AND y.created_at >= gm.joined_at) "
                "WHERE gm.login = ? ORDER BY activity DESC, g.id",
                (t, login, login, t, login)).fetchall()

    def g_rename(self, group_id: str, name: str, emoji: str) -> None:
        with self.tx() as conn:
            conn.execute("UPDATE groups SET name = ?, emoji = ? WHERE id = ?", (name, emoji, group_id))

    def g_set_muted(self, group_id: str, login: str, muted: bool) -> bool:
        with self.tx() as conn:
            return conn.execute("UPDATE group_members SET muted = ? WHERE group_id = ? AND login = ?",
                                (1 if muted else 0, group_id, login)).rowcount > 0

    def g_remove_member(self, group_id: str, login: str) -> dict:
        """Take login out of the group. If they owned it, ownership passes to
        the longest-standing member; if nobody is left, the group is deleted
        with everything in it (messages, reactions, votes, reads and invites
        cascade; the upload sweeper then unlinks its attachments).
        Returns {"removed", "new_owner", "deleted"}."""
        out = {"removed": False, "new_owner": None, "deleted": False}
        with self.tx() as conn:
            g = conn.execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
            if g is None or conn.execute("DELETE FROM group_members WHERE group_id = ? AND login = ?",
                                         (group_id, login)).rowcount == 0:
                return out
            out["removed"] = True
            conn.execute("DELETE FROM g_reads WHERE group_id = ? AND login = ?", (group_id, login))
            nxt = conn.execute("SELECT login FROM group_members WHERE group_id = ? ORDER BY joined_at, rowid LIMIT 1",
                               (group_id,)).fetchone()
            if nxt is None:
                conn.execute("DELETE FROM groups WHERE id = ?", (group_id,))
                out["deleted"] = True
            elif g["owner_login"] == login:
                conn.execute("UPDATE groups SET owner_login = ? WHERE id = ?", (nxt[0], group_id))
                out["new_owner"] = nxt[0]
        self.dirty = True
        self.checkpoint()
        return out

    def g_delete(self, group_id: str) -> bool:
        with self.tx() as conn:
            deleted = conn.execute("DELETE FROM groups WHERE id = ?", (group_id,)).rowcount > 0
        if deleted:
            self.dirty = True
            self.checkpoint()
        return deleted

    # invites

    def g_invite(self, group_id: str, inviter: str, invitee: str, lifetime_s: int,
                 max_members: int) -> tuple[sqlite3.Row | None, str | None]:
        t = now_ms()
        with self.tx() as conn:
            if conn.execute("SELECT 1 FROM group_members WHERE group_id = ? AND login = ?",
                            (group_id, invitee)).fetchone():
                return None, "already_member"
            conn.execute("DELETE FROM group_invites WHERE group_id = ? AND invitee_login = ? AND expires_at <= ?",
                         (group_id, invitee, t))
            if conn.execute("SELECT 1 FROM group_invites WHERE group_id = ? AND invitee_login = ?",
                            (group_id, invitee)).fetchone():
                return None, "already_invited"
            if self._g_size(conn, group_id) >= max_members:
                return None, "group_full"
            inv_id = secrets.token_urlsafe(18)
            conn.execute("INSERT INTO group_invites (id, group_id, inviter_login, invitee_login, created_at, expires_at) "
                         "VALUES (?, ?, ?, ?, ?, ?)", (inv_id, group_id, inviter, invitee, t, t + lifetime_s * 1000))
            return conn.execute("SELECT * FROM group_invites WHERE id = ?", (inv_id,)).fetchone(), None

    def g_invites_for(self, login: str) -> list[sqlite3.Row]:
        """Live invites TO login: only what the invite card shows."""
        with self.tx() as conn:
            return conn.execute(
                "SELECT i.id, i.group_id, i.inviter_login, i.created_at, i.expires_at, g.name, g.emoji, "
                "u.display_name AS i_display_name, u.nickname AS i_nickname, "
                "(SELECT COUNT(*) FROM group_members x WHERE x.group_id = g.id) AS members "
                "FROM group_invites i JOIN groups g ON g.id = i.group_id "
                "LEFT JOIN users u ON u.login = i.inviter_login "
                "WHERE i.invitee_login = ? AND i.expires_at > ? ORDER BY i.created_at DESC",
                (login, now_ms())).fetchall()

    def g_pending_invitees(self, group_id: str) -> set[str]:
        with self.tx() as conn:
            return {r[0] for r in conn.execute(
                "SELECT invitee_login FROM group_invites WHERE group_id = ? AND expires_at > ?", (group_id, now_ms()))}

    def g_accept_invite(self, inv_id: str, login: str, max_members: int,
                        max_groups: int) -> tuple[sqlite3.Row | None, str | None]:
        t = now_ms()
        with self.tx() as conn:
            inv = conn.execute("SELECT * FROM group_invites WHERE id = ? AND invitee_login = ? AND expires_at > ?",
                               (inv_id, login, t)).fetchone()
            if inv is None:
                return None, "not_found"
            gid = inv["group_id"]
            if not conn.execute("SELECT 1 FROM group_members WHERE group_id = ? AND login = ?", (gid, login)).fetchone():
                if self._g_size(conn, gid) >= max_members:
                    return None, "group_full"
                if self._g_count_for(conn, login) >= max_groups:
                    return None, "too_many_groups"
                conn.execute("INSERT INTO group_members (group_id, login, joined_at) VALUES (?, ?, ?)", (gid, login, t))
            conn.execute("DELETE FROM group_invites WHERE id = ?", (inv_id,))
            return conn.execute("SELECT * FROM groups WHERE id = ?", (gid,)).fetchone(), None

    def g_decline_invite(self, inv_id: str, login: str) -> bool:
        with self.tx() as conn:
            return conn.execute("DELETE FROM group_invites WHERE id = ? AND invitee_login = ?",
                                (inv_id, login)).rowcount > 0

    def g_delete_invites_of(self, login: str) -> list[str]:
        """Delete every pending invite sent TO or BY login (they're off the
        guest list). Returns the other people whose invites were deleted,
        so their invite cards can be refreshed."""
        with self.tx() as conn:
            others = [r[0] for r in conn.execute(
                "SELECT DISTINCT invitee_login FROM group_invites WHERE inviter_login = ? AND invitee_login != ?",
                (login, login))]
            conn.execute("DELETE FROM group_invites WHERE invitee_login = ? OR inviter_login = ?", (login, login))
            return others

    def g_invite_logins(self) -> set[str]:
        """Everyone with a pending invite, sent or received."""
        with self.tx() as conn:
            return {lg for r in conn.execute("SELECT inviter_login, invitee_login FROM group_invites") for lg in r}

    # messages

    def g_add_message(self, group_id: str, author: str, body: str, lifetime_s: int,
                      reply_to: str | None = None, *, kind: str = "text", data: str | None = None,
                      attachment: dict | None = None) -> sqlite3.Row | None:
        """Insert a group message. Returns None if reply_to isn't a live
        message in the SAME group (or the group is gone)."""
        t = now_ms()
        expires = t + lifetime_s * 1000
        with self.tx() as conn:
            if conn.execute("SELECT 1 FROM groups WHERE id = ?", (group_id,)).fetchone() is None:
                return None
            if reply_to is not None and conn.execute(
                "SELECT 1 FROM g_messages WHERE id = ? AND group_id = ? AND expires_at > ?", (reply_to, group_id, t),
            ).fetchone() is None:
                return None
            public_id = secrets.token_urlsafe(9)
            cur = conn.execute(
                "INSERT INTO g_messages (id, group_id, author_login, body, reply_to, created_at, expires_at, kind, data) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (public_id, group_id, author, body, reply_to, t, expires, kind, data))
            seq = cur.lastrowid
            if attachment is not None:
                self._insert_attachment(conn, attachment, "g:" + group_id, public_id, author, t, expires)
            if kind != "system":
                self._g_mark_read(conn, group_id, author, seq, t)
            return conn.execute(self._G_SELECT + "WHERE m.seq = ?", (seq,)).fetchone()

    def g_history(self, group_id: str, limit: int, since: int = 0) -> list[sqlite3.Row]:
        """since: the reader's joined_at. Messages from before they joined
        weren't encrypted to their devices and aren't returned."""
        with self.tx() as conn:
            rows = conn.execute(
                self._G_SELECT + "WHERE m.group_id = ? AND m.expires_at > ? AND m.created_at >= ? "
                "ORDER BY m.seq DESC LIMIT ?", (group_id, now_ms(), since, limit)).fetchall()
        return list(reversed(rows))

    def g_get_message(self, group_id: str, msg_id: str, since: int = 0) -> sqlite3.Row | None:
        with self.tx() as conn:
            return conn.execute(self._G_SELECT + "WHERE m.id = ? AND m.group_id = ? AND m.expires_at > ? "
                                "AND m.created_at >= ?", (msg_id, group_id, now_ms(), since)).fetchone()

    def g_put_extra(self, group_id: str, msg_id: str, login: str, kind: str, envelope: str, check,
                    since: int = 0) -> tuple[sqlite3.Row | None, str | None]:
        """Store login's ONE encrypted vote or reaction on a live message of
        THIS group (replacing their previous one). check(row) -> error or
        None runs inside the same transaction (closed polls etc.)."""
        return self._put_extra("g_messages", "group_id", "g_enc_extras", group_id, msg_id, login, kind,
                               envelope, check, since)

    def g_extras_for(self, group_id: str, since: int = 0) -> dict[str, dict[str, list]]:
        """{msg_id: {"vote": [(login, envelope)], "react": [...]}}"""
        return self._extras_for("g_messages", "group_id", "g_enc_extras", group_id, since)

    def g_reactions_for(self, group_id: str) -> dict[str, dict[str, list[str]]]:
        with self.tx() as conn:
            rows = conn.execute(
                "SELECT m.id AS message_id, r.login, r.emoji FROM g_reactions r JOIN g_messages m ON m.seq = r.message_seq "
                "WHERE m.group_id = ? AND m.expires_at > ? ORDER BY r.created_at", (group_id, now_ms())).fetchall()
        return _group_reactions(rows)

    def g_toggle_reaction(self, group_id: str, msg_id: str, login: str, emoji: str) -> dict[str, list[str]] | None:
        t = now_ms()
        with self.tx() as conn:
            row = conn.execute("SELECT seq FROM g_messages WHERE id = ? AND group_id = ? AND expires_at > ? "
                               "AND kind != 'system'", (msg_id, group_id, t)).fetchone()
            if row is None:
                return None
            seq = row[0]
            if conn.execute("DELETE FROM g_reactions WHERE message_seq = ? AND login = ? AND emoji = ?",
                            (seq, login, emoji)).rowcount == 0:
                conn.execute("INSERT INTO g_reactions (message_seq, login, emoji, created_at) VALUES (?, ?, ?, ?)",
                             (seq, login, emoji, t))
            rows = conn.execute("SELECT ? AS message_id, login, emoji FROM g_reactions WHERE message_seq = ? "
                                "ORDER BY created_at", (msg_id, seq)).fetchall()
        return _group_reactions(rows).get(msg_id, {})

    def g_vote(self, group_id: str, msg_id: str, login: str, check) -> tuple[sqlite3.Row | None, dict, str | None]:
        t = now_ms()
        with self.tx() as conn:
            row = conn.execute(self._G_SELECT + "WHERE m.id = ? AND m.group_id = ? AND m.expires_at > ?",
                               (msg_id, group_id, t)).fetchone()
            if row is None:
                return None, {}, "not_found"
            choice, multi = check(row["kind"], row["data"])
            self._apply_vote(conn, "g_msg_votes", "message_seq", row["seq"], login, choice, multi, t)
            rows = conn.execute("SELECT ? AS message_id, login, choice FROM g_msg_votes WHERE message_seq = ? "
                                "ORDER BY created_at", (msg_id, row["seq"])).fetchall()
        return row, _group_votes(rows).get(msg_id, {}), None

    def g_votes_for(self, group_id: str) -> dict[str, dict[str, list[str]]]:
        with self.tx() as conn:
            rows = conn.execute(
                "SELECT m.id AS message_id, v.login, v.choice FROM g_msg_votes v JOIN g_messages m ON m.seq = v.message_seq "
                "WHERE m.group_id = ? AND m.expires_at > ? ORDER BY v.created_at", (group_id, now_ms())).fetchall()
        return _group_votes(rows)

    def g_set_message_data(self, group_id: str, msg_id: str, data: str) -> None:
        with self.tx() as conn:
            conn.execute("UPDATE g_messages SET data = ? WHERE id = ? AND group_id = ?", (data, msg_id, group_id))

    @staticmethod
    def _g_mark_read(conn, group_id: str, login: str, seq: int, t: int) -> int:
        return conn.execute(
            "INSERT INTO g_reads (group_id, login, read_seq, read_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(group_id, login) DO UPDATE SET read_seq = excluded.read_seq, read_at = excluded.read_at "
            "WHERE excluded.read_seq > g_reads.read_seq", (group_id, login, seq, t)).rowcount

    def g_set_read(self, group_id: str, login: str, msg_id: str) -> bool:
        t = now_ms()
        with self.tx() as conn:
            row = conn.execute("SELECT seq FROM g_messages WHERE id = ? AND group_id = ? AND expires_at > ?",
                               (msg_id, group_id, t)).fetchone()
            if row is None:
                return False
            return self._g_mark_read(conn, group_id, login, row[0], t) > 0

    def g_seen_map(self, group_id: str) -> dict[str, str]:
        """{member login: id of the newest live message they've read}."""
        with self.tx() as conn:
            rows = conn.execute(
                "SELECT r.login, (SELECT m.id FROM g_messages m WHERE m.group_id = r.group_id AND m.expires_at > ? "
                "                 AND m.seq <= r.read_seq ORDER BY m.seq DESC LIMIT 1) AS mid "
                "FROM g_reads r JOIN group_members gm ON gm.group_id = r.group_id AND gm.login = r.login "
                "WHERE r.group_id = ?", (now_ms(), group_id)).fetchall()
        return {r["login"]: r["mid"] for r in rows if r["mid"]}

    def g_delete_message(self, msg_id: str) -> str | None:
        """Delete one group message (admin acting on a report). Returns its group."""
        with self.tx() as conn:
            row = conn.execute("SELECT group_id FROM g_messages WHERE id = ?", (msg_id,)).fetchone()
            if row is None:
                return None
            conn.execute("DELETE FROM g_messages WHERE id = ?", (msg_id,))
        self.dirty = True
        self.checkpoint()
        return row[0]

    def g_delete_expired(self) -> tuple[dict[str, list[str]], int]:
        """Real deletes of expired group messages and invites. Groups persist.
        Returns ({group: [message ids]}, expired invite count)."""
        t = now_ms()
        with self.tx() as conn:
            gone: dict[str, list[str]] = {}
            for r in conn.execute("SELECT group_id, id FROM g_messages WHERE expires_at <= ?", (t,)):
                gone.setdefault(r[0], []).append(r[1])
            if gone:
                conn.execute("DELETE FROM g_messages WHERE expires_at <= ?", (t,))
            invites = conn.execute("DELETE FROM group_invites WHERE expires_at <= ?", (t,)).rowcount
        if gone or invites:
            self.dirty = True
            self.checkpoint()
        return gone, invites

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
            # defaults: groups are invite-only, so their messages notify unless muted
            return {"dm": True, "chat": True, "story": False}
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
