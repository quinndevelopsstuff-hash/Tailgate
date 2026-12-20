"""Direct messages: one-on-one conversations between two allowlisted users.

Authorization model (the important part):

* Every DM event goes through `participant()`, which loads the conversation
  by its random id and checks that the CURRENT socket's login (re-checked
  against the allowlist on every event) is one of its two users. Ids from
  the client are never trusted on their own. A wrong or foreign id gets
  the same "not_found" as a nonexistent one, so ids can't be probed.
* Every message, reaction, read pointer and reply lookup is scoped to that
  conversation in SQL, so a message id from one conversation is useless in
  another.
* DM events are only ever emitted to the conversation's Socket.IO room
  ("dm:<id>") or to the acting user's own sockets. Nothing here broadcasts.
  A socket joins a room only after the participant check (on connect, for
  the user's own conversations, or after `participant()` passes).
* DMs live in separate tables (see db.py), so group-chat handlers such as
  `react`, `seen` and `admin_delete`, and the group expiry broadcast, can't
  reach them even with a guessed id.
* Before anything is emitted to a room, both participants are re-checked
  against the allowlist and a removed user's sockets are disconnected first.
  A watchdog does the same every few seconds, so editing allowlist.txt by
  hand cuts someone off immediately too.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time

from flask import request

from . import extras
from .db import REPLY_SNIPPET, AttachmentClaimError

log = logging.getLogger("tailgate")

CONV_ID = re.compile(r"^[A-Za-z0-9_-]{24}$")
MSG_ID = re.compile(r"^[A-Za-z0-9_-]{12}$")
PREVIEW_CHARS = 120
TYPING_MIN_INTERVAL = 1.0
WATCHDOG_EVERY_S = 3


def room_of(conv_id: str) -> str:
    return "dm:" + conv_id


def install(socketio, cfg, db, allow, h):
    """h: display_name, rules_ok, is_admin, current_login, require_admin,
    presence, limiter (shared with group chat), react_limiter, report_limiter,
    clean_body, reactions, uid, rx_uids, login_for_uid, notify.
    Logins never go to browsers: users are identified by h.uid(login)."""
    server = socketio.server
    typing_last: dict[tuple[str, str], float] = {}
    typing_lock = threading.Lock()

    # ---- helpers ----------------------------------------------------------

    def name_of(login: str) -> str:
        u = db.get_user(login)
        return h.display_name(login, u["display_name"] if u else None, u["nickname"] if u else None)

    def other_of(conv, login: str) -> str:
        return conv["user_b"] if conv["user_a"] == login else conv["user_a"]

    def kick(login: str) -> None:
        """Disconnect every socket of a login that is no longer allowed."""
        for sid in h.presence.sids_for(login):
            try:
                socketio.emit("removed", {}, to=sid)
                server.disconnect(sid, namespace="/")
            except Exception:
                log.exception("Couldn't disconnect a removed user's socket")

    def emit_conv(conv, event: str, payload: dict, skip_sid=None) -> None:
        """The ONLY way DM data leaves the server: to the conversation room.
        Removed participants are cut off first, and a participant who blocked
        the other never receives anything from this conversation."""
        skip = [skip_sid] if skip_sid else []
        for p in (conv["user_a"], conv["user_b"]):
            if not allow.is_allowed(p):
                kick(p)
        blocked_a, blocked_b = db.dm_block_state(conv["user_a"], conv["user_b"])
        if blocked_a:
            skip += h.presence.sids_for(conv["user_a"])
        if blocked_b:
            skip += h.presence.sids_for(conv["user_b"])
        socketio.emit(event, payload, to=room_of(conv["id"]), skip_sid=skip or None)

    def join(login: str, conv_id: str, sids=None) -> None:
        for sid in (sids if sids is not None else h.presence.sids_for(login)):
            server.enter_room(sid, room_of(conv_id), namespace="/")

    def leave(login: str, conv_id: str) -> None:
        for sid in h.presence.sids_for(login):
            server.leave_room(sid, room_of(conv_id), namespace="/")

    def participant(data, *, write: bool = False):
        """Returns (login, conv, other, error). The single gate for every DM
        event: valid socket login, conversation exists, login is in it, the
        login hasn't blocked the other (the conversation is hidden for them),
        and for writes: no block either way and the other is still allowed."""
        login = h.current_login()
        if not login:
            return None, None, None, "not_invited"
        conv_id = data.get("conv") if isinstance(data, dict) else None
        return check_participant(login, conv_id, write=write)

    def check_participant(login: str, conv_id, *, write: bool = False):
        """participant() for a login that's already authenticated: the same
        checks, shared with the HTTP attachment routes (uploads_api.py)."""
        if not isinstance(conv_id, str) or not CONV_ID.fullmatch(conv_id):
            return login, None, None, "not_found"
        conv = db.dm_get_conversation(conv_id)
        if conv is None or login not in (conv["user_a"], conv["user_b"]):
            return login, None, None, "not_found"   # same answer as "doesn't exist"
        other = other_of(conv, login)
        i_blocked, they_blocked = db.dm_block_state(login, other)
        if i_blocked:
            return login, None, None, "blocked"
        if write:
            if not allow.is_allowed(other):
                return login, None, None, "user_removed"
            if they_blocked:
                return login, None, None, "cant_message"
            if not h.rules_ok(login):
                return login, None, None, "rules"
        return login, conv, other, None

    def msg_id_arg(data, key="id") -> str | None:
        v = data.get(key) if isinstance(data, dict) else None
        return v if isinstance(v, str) and MSG_ID.fullmatch(v) else None

    def reply_payload(row) -> dict | None:
        if row["reply_to"] is None:
            return None
        if row["r_id"] is None or row["r_expires"] <= int(time.time() * 1000):
            return {"id": row["reply_to"], "expired": True}
        body = row["r_body"]
        if len(body) > REPLY_SNIPPET:
            body = body[:REPLY_SNIPPET].rstrip() + "\u2026"
        return {"id": row["r_id"], "expired": False, "author": h.uid(row["r_author"]),
                "name": h.display_name(row["r_author"], row["r_display_name"], row["r_nickname"]), "body": body}

    def sealed(extras_of_msg, kind: str) -> list[dict]:
        """[{author uid, envelope}]: one message's encrypted votes or reactions."""
        return [{"author": h.uid(lg), "envelope": json.loads(env)} for lg, env in (extras_of_msg or {}).get(kind, [])]

    def msg_payload(row, extras_of_msg=None) -> dict:
        common = {"sealed_votes": sealed(extras_of_msg, "vote"), "sealed_reactions": sealed(extras_of_msg, "react")}
        if row["kind"] == "enc":
            # end-to-end encrypted text, poll or plan: the stored envelope goes
            # out as-is; the server knows no body and no reply target
            return {
                "id": row["id"], "conv": row["conversation_id"], "author": h.uid(row["author_login"]),
                "name": h.display_name(row["author_login"], row["display_name"], row["nickname"]),
                "kind": "enc", "envelope": json.loads(row["body"]), "data": extras.loads(row["data"]),
                "votes": {}, "body": "", "created_at": row["created_at"], "expires_at": row["expires_at"],
                "reply_to": None, "reply": None, "reactions": {}, **common,
                **({"opened": [h.uid(lg) for lg in db.viewonce_opened(row["conversation_id"], row["id"])]}
                   if extras.att_kind(row) == "viewonce" else {}),
            }
        return {**common,
            "id": row["id"], "conv": row["conversation_id"], "author": h.uid(row["author_login"]),
            "name": h.display_name(row["author_login"], row["display_name"], row["nickname"]),
            "kind": row["kind"], "data": extras.loads(row["data"]), "votes": {},
            "body": row["body"], "created_at": row["created_at"], "expires_at": row["expires_at"],
            "reply_to": row["reply_to"], "reply": reply_payload(row), "reactions": {},
        }

    def conv_header(conv, login: str) -> dict:
        other = other_of(conv, login)
        _, they_blocked = db.dm_block_state(login, other)
        removed = not allow.is_allowed(other)
        return {"id": conv["id"], "other": h.uid(other), "other_name": name_of(other), "removed": removed,
                "other_is_bot": h.is_bot(other),
                "can_send": not removed and not they_blocked}

    # ---- connect / removal ---------------------------------------------------

    def on_connect(login: str, sid: str) -> None:
        """Join this socket to the rooms of the login's own conversations
        (found by login, so the participant check is the query itself),
        except ones the login has hidden by blocking the other person."""
        for conv in db.dm_conversations_of(login):
            i_blocked, _ = db.dm_block_state(login, other_of(conv, login))
            if not i_blocked:
                server.enter_room(sid, room_of(conv["id"]), namespace="/")

    def on_user_removed(login: str) -> None:
        """Cut a removed user off and tell their DM partners."""
        sids = h.presence.sids_for(login)
        h.end_call(login)   # their call ends before they're cut off
        kick(login)
        h.forget_push(login)
        for conv in db.dm_conversations_of(login):
            socketio.emit("dm_user_removed", {"conv": conv["id"], "uid": h.uid(login)},
                          to=room_of(conv["id"]), skip_sid=sids or None)
        h.also_removed(login)   # out of every group, pending invites deleted

    def watchdog() -> None:
        while True:
            socketio.sleep(WATCHDOG_EVERY_S)
            try:
                for login in h.presence.online_logins():
                    if not allow.is_allowed(login):
                        log.info("Disconnecting a user who is no longer on the allowlist")
                        on_user_removed(login)
            except Exception:
                log.exception("DM watchdog error")

    # ---- events ---------------------------------------------------------------

    @socketio.on("dm_list")
    def on_dm_list(*_args):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        blocked = {r["login"] for r in db.dm_blocked_by(login)}
        out = []
        for r in db.dm_list(login):
            if r["other"] in blocked:
                continue   # hidden for the blocker
            body, envelope = r["last_body"], None
            if r["last_kind"] == "enc":
                body, envelope = "", json.loads(r["last_body"])   # the phone decrypts its own preview
                data = extras.loads(r["last_data"])
            elif len(body) > PREVIEW_CHARS:
                body = body[:PREVIEW_CHARS].rstrip() + "\u2026"
            out.append({
                "id": r["id"], "other": h.uid(r["other"]), "other_name": name_of(r["other"]),
                "removed": not allow.is_allowed(r["other"]), "unread": bool(r["unread"]),
                "other_is_bot": h.is_bot(r["other"]),
                "last": {"id": r["last_id"], "author": h.uid(r["last_author"]), "body": body, "kind": r["last_kind"],
                         **({"envelope": envelope, "data": data} if envelope is not None else {}),
                         "created_at": r["last_created"], "expires_at": r["last_expires"]},
            })
        return {"ok": True, "conversations": out}

    @socketio.on("dm_contacts")
    def on_dm_contacts(*_args):
        """People you can start a DM with: allowlisted, not you, not blocked by you."""
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        blocked = {r["login"] for r in db.dm_blocked_by(login)}
        logins = set(allow.logins())
        if cfg.admin_login:
            logins.add(cfg.admin_login)
        if allow.bot_login:
            logins.add(allow.bot_login)   # Orbit Bot, shown with its badge
        online = set(h.presence.online_logins())
        users = [{"uid": h.uid(lg), "name": name_of(lg), "online": lg in online, "is_bot": h.is_bot(lg)}
                 for lg in logins if lg != login and lg not in blocked]
        users.sort(key=lambda u: u["name"].lower())
        return {"ok": True, "users": users}

    @socketio.on("dm_open")
    def on_dm_open(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        raw = data.get("uid") if isinstance(data, dict) else None
        if not isinstance(raw, str):
            return {"ok": False, "error": "bad_request"}
        target = h.login_for_uid(raw)   # only resolves to someone allowed in
        if target == login:
            return {"ok": False, "error": "self"}
        if target is None or not allow.is_allowed(target):
            return {"ok": False, "error": "not_allowed"}
        i_blocked, _ = db.dm_block_state(login, target)
        if i_blocked:
            return {"ok": False, "error": "you_blocked"}
        conv = db.dm_open_conversation(login, target, cfg.message_lifetime_seconds)
        # both are participants: put their sockets in the room (not a blocker's)
        join(login, conv["id"])
        if not db.dm_block_state(target, login)[0]:
            join(target, conv["id"])
        return {"ok": True, "conversation": conv_header(conv, login)}

    @socketio.on("dm_history")
    def on_dm_history(data):
        login, conv, other, err = participant(data)
        if err:
            return {"ok": False, "error": err}
        join(login, conv["id"], sids=[request.sid])   # after the participant check
        ex = db.dm_extras_for(conv["id"])
        return {
            "ok": True, "conversation": conv_header(conv, login),
            "messages": [msg_payload(r, ex.get(r["id"])) for r in db.dm_history(conv["id"], cfg.history_limit)],
            "seen_upto": db.dm_seen_upto(conv["id"], other),
        }

    @socketio.on("dm_send")
    def on_dm_send(data):
        """DM text is end-to-end encrypted (Phase E1): the only thing accepted
        is an envelope, checked for SHAPE (and that it's addressed to exactly
        the two people's current devices). The server can't read it. The
        short fuse stays server-visible so the message is deleted on time."""
        login, conv, other, err = participant(data, write=True)
        if err:
            return {"ok": False, "error": err}
        if "body" in data:
            return {"ok": False, "error": "encryption_required"}
        try:
            fuse = extras.fuse_seconds(data.get("fuse"), cfg.message_lifetime_seconds)
        except extras.Invalid as e:
            return {"ok": False, "error": str(e)}
        # Phase E3: an attachment message names its finished encrypted upload,
        # which must be the sender's, for THIS DM, and not sent before.
        attachment, meta = None, {"type": "text"}
        if "att" in data:
            attachment, meta, err = h.claim_attachment(login, conv["id"], data.get("att"))
            if err:
                return {"ok": False, "error": err}
        # every new envelope is v3 (Phase E3.5): wrapped to daily keys
        text, err = h.check_envelope(data.get("envelope"), conv, login, other)
        if err:
            return {"ok": False, "error": err}
        if not h.limiter.allow(login):   # the SAME budget as group chat
            return {"ok": False, "error": "rate_limited"}
        try:
            row = db.dm_add_message(conv["id"], login, text, fuse or cfg.message_lifetime_seconds, kind="enc",
                                    data=extras.dumps({**meta, **({"fuse": fuse} if fuse else {})}),
                                    attachment=attachment)
        except AttachmentClaimError:
            return {"ok": False, "error": "bad_attachment"}
        if fuse:
            h.wake_sweeper()
        with typing_lock:
            typing_last.pop((login, conv["id"]), None)
        emit_conv(conv, "dm_message", msg_payload(row))
        h.notify_dm(login, other)   # queued; blocks, removal, visibility checked server-side
        return {"ok": True, "id": row["id"]}

    def add_and_emit(conv, login: str, other: str, kind: str, body: str, data, reply_to=None, attachment=None):
        row = db.dm_add_message(conv["id"], login, body, cfg.message_lifetime_seconds, reply_to=reply_to,
                                kind=kind, data=extras.dumps(data), attachment=attachment)
        if row is None:
            return None
        emit_conv(conv, "dm_message", msg_payload(row))   # room-only, like text DMs
        h.notify_dm(login, other)   # zero-content push
        return row

    def system_line(conv_id: str, author: str, text: str, read_by: tuple[str, ...] = (), data=None) -> None:
        """A centered line in the DM ("Missed call", "Voice call · 4:12"),
        written by the server. It expires like any other message and gets no
        push of its own."""
        conv = db.dm_get_conversation(conv_id)
        if conv is None or author not in (conv["user_a"], conv["user_b"]):
            return
        row = db.dm_add_message(conv_id, author, text, cfg.message_lifetime_seconds, kind="system",
                                data=extras.dumps(data) if data else None, read_by=read_by)
        if row is not None:
            emit_conv(conv, "dm_message", msg_payload(row))

    def can_read(login: str, conv_id: str) -> bool:
        return check_participant(login, conv_id)[3] is None

    def can_write(login: str, conv_id: str) -> str | None:
        """None if login may post in conv_id, else the error code."""
        return check_participant(login, conv_id, write=True)[3]

    @socketio.on("dm_post")
    def on_dm_post(data):
        """An encrypted poll or plan (Phase E2), or a dice roll (made on the
        server, so it stays server-made plaintext)."""
        login, conv, other, err = participant(data, write=True)
        if err:
            return {"ok": False, "error": err}
        kind = data.get("type")
        if kind in ("poll", "plan"):
            if "question" in data or "title" in data or "body" in data:
                return {"ok": False, "error": "encryption_required"}
            text, err = h.check_envelope(data.get("envelope"), conv, login, other, scope="dm")
            if err:
                return {"ok": False, "error": err}
            if not h.limiter.allow(login):
                return {"ok": False, "error": "rate_limited"}
            row = add_and_emit(conv, login, other, "enc", text, {"type": kind})
            return {"ok": True, "id": row["id"]} if row is not None else {"ok": False, "error": "not_found"}
        if kind != "dice":
            return {"ok": False, "error": "bad_request"}
        try:
            kind, body, payload = extras.build(kind, data)
        except extras.Invalid as e:
            return {"ok": False, "error": str(e)}
        if not h.limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        row = add_and_emit(conv, login, other, kind, body, payload)
        if row is None:
            return {"ok": False, "error": "not_found"}
        return {"ok": True, "id": row["id"]}

    @socketio.on("dm_viewonce_open")
    def on_dm_viewonce_open(data):
        login, conv, _other, err = participant(data)
        if err:
            return {"ok": False, "error": err}
        msg_id = msg_id_arg(data)
        row = db.dm_get_message(conv["id"], msg_id) if msg_id else None
        if row is None or extras.att_kind(row) != "viewonce":
            return {"ok": False, "error": "not_found"}
        token, err = h.viewonce_token(login, conv["id"], msg_id, row["author_login"])
        if err:
            return {"ok": False, "error": err}
        return {"ok": True, "url": "/v/" + token}

    def viewonce_opened(conv_id: str, msg_id: str, logins: list[str]) -> None:
        conv = db.dm_get_conversation(conv_id)
        if conv is not None:
            emit_conv(conv, "dm_viewonce_opened", {"conv": conv_id, "id": msg_id, "opened": [h.uid(lg) for lg in logins]})

    def put_extra(data, kind: str):
        """dm_vote / dm_react: {conv, target, envelope}. ONE encrypted vote or
        reaction per (message, person), replacing their last one; addressed
        to both people's devices. The server can't read it."""
        login, conv, other, err = participant(data, write=True)
        if err:
            return {"ok": False, "error": err}
        if "choice" in data or "emoji" in data:
            return {"ok": False, "error": "encryption_required"}
        target = msg_id_arg(data, "target")
        if target is None:
            return {"ok": False, "error": "bad_request"}
        text, err = h.check_envelope(data.get("envelope"), conv, login, other, scope=kind, target=target)
        if err:
            return {"ok": False, "error": err}
        if not h.react_limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        _row, err = db.dm_put_extra(conv["id"], target, login, kind, text,
                                    extras.vote_target_check if kind == "vote" else extras.react_target_check)
        if err:
            return {"ok": False, "error": err}
        emit_conv(conv, "dm_extra", {"conv": conv["id"], "id": target, "kind": kind, "author": h.uid(login),
                                     "envelope": json.loads(text)})
        return {"ok": True}

    @socketio.on("dm_vote")
    def on_dm_vote(data):
        return put_extra(data, "vote")

    @socketio.on("dm_poll_close")
    def on_dm_poll_close(data):
        login, conv, _other, err = participant(data)
        if err:
            return {"ok": False, "error": err}
        msg_id = msg_id_arg(data)
        row = db.dm_get_message(conv["id"], msg_id) if msg_id else None
        if row is None:
            return {"ok": False, "error": "not_found"}
        if row["author_login"] != login:
            return {"ok": False, "error": "forbidden"}
        new = extras.closed_poll(row["kind"], row["data"])
        if new is None:
            return {"ok": False, "error": "bad_request"}
        db.dm_set_message_data(conv["id"], msg_id, new)
        emit_conv(conv, "dm_message_data", {"conv": conv["id"], "id": msg_id, "data": extras.loads(new)})
        return {"ok": True}

    @socketio.on("dm_react")
    def on_dm_react(data):
        return put_extra(data, "react")

    @socketio.on("dm_typing")
    def on_dm_typing(data):
        login, conv, _other, err = participant(data, write=True)
        if err:
            return
        key = (login, conv["id"])
        t = time.monotonic()
        with typing_lock:
            if t - typing_last.get(key, 0.0) < TYPING_MIN_INTERVAL:
                return
            typing_last[key] = t
        emit_conv(conv, "dm_typing", {"conv": conv["id"], "uid": h.uid(login), "name": name_of(login)},
                  skip_sid=request.sid)

    @socketio.on("dm_seen")
    def on_dm_seen(data):
        login, conv, _other, err = participant(data)
        if err:
            return {"ok": False}
        msg_id = msg_id_arg(data)
        if msg_id is None:
            return {"ok": False}
        if db.dm_set_read(conv["id"], login, msg_id):
            emit_conv(conv, "dm_seen", {"conv": conv["id"], "uid": h.uid(login), "id": msg_id})
        return {"ok": True}

    @socketio.on("dm_report")
    def on_dm_report(data):
        login, conv, _other, err = participant(data)
        if err:
            return {"ok": False, "error": err}
        msg_id = msg_id_arg(data)
        msg = db.dm_get_message(conv["id"], msg_id) if msg_id else None
        if msg is None or msg["kind"] == "system":
            return {"ok": False, "error": "not_found"}
        if msg["author_login"] == login:
            return {"ok": False, "error": "own_message"}
        provided, att = None, None
        if msg["kind"] == "enc":
            # The server can't read it: the reporter's device sends its own
            # decrypted copy of this ONE message, stored marked as such. For
            # an attachment, also the key to THAT ONE attachment.
            copy = data.get("copy")
            if not isinstance(copy, str):
                return {"ok": False, "error": "copy_required"}
            provided = h.clean_body(copy)
            if not provided or len(provided) > cfg.max_message_length:
                return {"ok": False, "error": "bad_request"}
        if not h.report_limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        if msg["kind"] == "enc":
            att, err = h.report_attachment(conv["id"], msg, data)
            if err:
                return {"ok": False, "error": err}
        if db.dm_add_report(login, msg, cfg.message_lifetime_seconds, provided_body=provided, att=att) and cfg.admin_login:
            # a content-free nudge so an open admin page refreshes
            for sid in h.presence.sids_for(cfg.admin_login):
                socketio.emit("reports_changed", {}, to=sid)
        log.info("A DM message was reported to the admin")
        return {"ok": True}

    @socketio.on("dm_block")
    def on_dm_block(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        raw = data.get("uid") if isinstance(data, dict) else None
        target = h.login_for_uid(raw)
        if target is None:
            return {"ok": False, "error": "bad_request"}
        if target == login:
            return {"ok": False, "error": "self"}
        db.dm_block(login, target)
        h.call_blocked(login, target)   # a call between them (even one ringing) ends now
        conv = db.dm_conversation_between(login, target)
        if conv is not None:
            leave(login, conv["id"])   # the blocker stops receiving anything from it
            for sid in h.presence.sids_for(login):
                socketio.emit("dm_hidden", {"conv": conv["id"]}, to=sid)
        return {"ok": True}

    @socketio.on("dm_unblock")
    def on_dm_unblock(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        raw = data.get("uid") if isinstance(data, dict) else None
        # resolve among the people this user has blocked (even if since removed)
        target = h.ids.login_for(raw, [r["login"] for r in db.dm_blocked_by(login)])
        if target is None or not db.dm_unblock(login, target):
            return {"ok": False, "error": "not_found"}
        conv = db.dm_conversation_between(login, target)
        if conv is not None:
            join(login, conv["id"])
        return {"ok": True}

    @socketio.on("dm_blocks")
    def on_dm_blocks(*_args):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        return {"ok": True, "users": [
            {"uid": h.uid(r["login"]), "name": h.display_name(r["login"], r["display_name"], r["nickname"]),
             "is_bot": h.is_bot(r["login"])}
            for r in db.dm_blocked_by(login) if allow.is_allowed(r["login"])   # never send removed users
        ]}

    # ---- admin: reports only, never conversations ------------------------------

    def admin_payload() -> dict:
        return {"reports": [{
            "id": r["id"],
            "sender": r["sender_login"], "sender_name": h.display_name(r["sender_login"], r["s_display_name"], r["s_nickname"]),
            "reporter_name": h.display_name(r["reporter"], r["r_display_name"], r["r_nickname"]),
            "source": r["source"],   # "dm" or "group"; never which conversation or group
            "reporter_provided": bool(r["reporter_provided"]),   # an encrypted DM: text from the reporter's phone
            "body": r["body"], "message_created_at": r["message_created_at"],
            "created_at": r["created_at"], "expires_at": r["expires_at"], "message_alive": bool(r["alive"]),
            # E3: an encrypted attachment, openable with the key the reporter provided
            "attachment": ({"kind": r["att_kind"], "size": r["att_size"],
                            "url": "/admin/report/%d/attachment" % r["id"]} if r["att_storage"] else None),
        } for r in db.dm_reports()]}

    def report_id_arg(data) -> int | None:
        v = data.get("id") if isinstance(data, dict) else None
        return v if isinstance(v, int) and not isinstance(v, bool) else None

    @socketio.on("admin_report_dismiss")
    def on_admin_report_dismiss(data):
        if not h.require_admin():
            return {"ok": False, "error": "forbidden"}
        rid = report_id_arg(data)
        if rid is None or not db.dm_delete_report(rid):
            return {"ok": False, "error": "not_found"}
        return {"ok": True}

    @socketio.on("admin_report_delete_message")
    def on_admin_report_delete_message(data):
        """Delete the ONE reported message from its conversation or group.
        The admin never learns which one that is."""
        if not h.require_admin():
            return {"ok": False, "error": "forbidden"}
        rid = report_id_arg(data)
        report = db.dm_get_report(rid) if rid is not None else None
        if report is None:
            return {"ok": False, "error": "not_found"}
        if report["source"] == "group":
            h.group_delete_message(report["message_id"])
            db.dm_delete_report(rid)
            h.wake_sweeper()
            return {"ok": True}
        conv_id = db.dm_delete_message(report["message_id"])
        db.dm_delete_report(rid)
        if conv_id:
            conv = db.dm_get_conversation(conv_id)
            if conv is not None:
                emit_conv(conv, "dm_removed", {"conv": conv_id, "ids": [report["message_id"]], "reason": "deleted"})
        h.wake_sweeper()   # its attachment, if any, leaves the disk now
        return {"ok": True}

    # ---- expiry ---------------------------------------------------------------

    def sweep() -> None:
        gone, convs, reports = db.dm_delete_expired()
        for conv_id, ids in gone.items():
            socketio.emit("dm_removed", {"conv": conv_id, "ids": ids, "reason": "expired"}, to=room_of(conv_id))
        for conv_id in convs:
            socketio.emit("dm_conv_removed", {"conv": conv_id}, to=room_of(conv_id))
            server.close_room(room_of(conv_id), namespace="/")
        if gone:
            log.info("Expired %d direct message(s)", sum(len(v) for v in gone.values()))
        if reports:
            log.info("Expired %d report(s)", reports)
        with typing_lock:
            cutoff = time.monotonic() - 60
            for k in [k for k, v in typing_last.items() if v < cutoff]:
                del typing_last[k]

    db.dm_clamp_reports(cfg.message_lifetime_seconds)   # reports never outlive their message
    socketio.start_background_task(watchdog)

    return type("DMs", (), {
        "on_connect": staticmethod(on_connect), "on_user_removed": staticmethod(on_user_removed),
        "sweep": staticmethod(sweep), "admin_payload": staticmethod(admin_payload),
        "can_read": staticmethod(can_read),
        "can_write": staticmethod(can_write), "viewonce_opened": staticmethod(viewonce_opened),
        "system_line": staticmethod(system_line), "check_participant": staticmethod(check_participant),
        "kick": staticmethod(kick), "room_of": staticmethod(room_of),
        "conversations_of": staticmethod(lambda login: [c["id"] for c in db.dm_conversations_of(login)]),
    })()
