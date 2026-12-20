"""Invite-only group chats (Phase 9). They replace the old everyone room.

Authorization model (the important part), the same shape as dms.py:

* Every group event goes through `member()`, which loads the group by its
  random id and checks that the CURRENT socket's login (re-checked against
  the allowlist on every event) is in group_members RIGHT NOW. Ids from the
  client are never trusted on their own. A non-member, an invitee who hasn't
  accepted, a removed member and the server admin (unless a member) all get
  the same "not_found" as for a group that doesn't exist.
* Every message, reaction, vote, read pointer and reply lookup is scoped to
  that group in SQL, so a message id from one group is useless in another.
* Group events are only ever emitted to the group's Socket.IO room
  ("g:<id>"), or to the acting user's own sockets. A socket joins the room
  only after the membership check, and every socket of a person who leaves
  or is removed leaves the room BEFORE anything else is emitted.
* An invitee sees only the invite card (group name, emoji, who invited them,
  member count) until they accept: no messages, no member list.
* Phase E2: text, polls, plans, votes and reactions are end-to-end encrypted.
  The server accepts only envelopes addressed to every active device of every
  current member (e2ee.check_group_envelope), stores them as they are, and
  returns a member only the messages created after they joined. Dice stay
  server-made plaintext. Phase E3: chat attachments too: g_send can name an
  encrypted upload (`att`), which becomes the message's attachment.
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

GROUP_ID = re.compile(r"^[A-Za-z0-9_-]{24}$")
INVITE_ID = GROUP_ID
MSG_ID = re.compile(r"^[A-Za-z0-9_-]{12}$")
NAME_MAX = 40
PREVIEW_CHARS = 120
INVITE_LIFETIME_S = 24 * 3600
TYPING_MIN_INTERVAL = 1.0
MAX_INVITES_PER_CALL = 50

_CTRL = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_WS = re.compile(r"\s+")
# One emoji grapheme: a flag (two regional indicators), a keycap, or an emoji
# with optional variation selector / skin tone / tag sequence, joined by ZWJ.
_E = (r"[\u00a9\u00ae\u203c\u2049\u2122\u2139\u2194-\u21aa\u231a-\u23ff\u24c2\u25aa-\u27bf"
      r"\u2934\u2935\u2b05-\u2b55\u3030\u303d\u3297\u3299\U0001F000-\U0001FAFF]")
_MOD = r"[\ufe0f\U0001F3FB-\U0001F3FF\U000E0020-\U000E007F]"
EMOJI = re.compile(r"^(?:[\U0001F1E6-\U0001F1FF]{2}|[0-9#*]\ufe0f?\u20e3|"
                   + _E + _MOD + r"*(?:\u200d" + _E + _MOD + r"*)*)$")
EMOJI_MAX_CODEPOINTS = 32


def room_of(group_id: str) -> str:
    return "g:" + group_id


def clean_name(raw) -> str | None:
    """1-40 characters of plain text, or None."""
    if not isinstance(raw, str):
        return None
    name = _WS.sub(" ", _CTRL.sub("", raw)).strip()
    return name if 1 <= len(name) <= NAME_MAX else None


def clean_emoji(raw) -> str | None:
    """'' (no emoji), one emoji grapheme, or None if it's anything else."""
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str) or len(raw) > EMOJI_MAX_CODEPOINTS:
        return None
    raw = raw.strip()
    return raw if EMOJI.fullmatch(raw) else None


def install(socketio, cfg, db, allow, h):
    """h: display_name, rules_ok, current_login, presence, limiter,
    react_limiter, report_limiter, clean_body, reactions, uid, rx_uids,
    login_for_uid, ids, notify(kind, actor, recipients), wake_sweeper,
    viewonce_token, admin_nudge, check_envelope(env, gid, sender, scope,
    target), envelope(stored text) -> dict. Logins never
    go to browsers."""
    server = socketio.server
    typing_last: dict[tuple[str, str], float] = {}
    typing_lock = threading.Lock()

    # ---- helpers ----------------------------------------------------------

    def name_of(login: str) -> str:
        u = db.get_user(login)
        return h.display_name(login, u["display_name"] if u else None, u["nickname"] if u else None)

    def join(login: str, gid: str, sids=None) -> None:
        for sid in (sids if sids is not None else h.presence.sids_for(login)):
            server.enter_room(sid, room_of(gid), namespace="/")

    def leave(login: str, gid: str) -> None:
        for sid in h.presence.sids_for(login):
            server.leave_room(sid, room_of(gid), namespace="/")

    def to_user(login: str, event: str, payload: dict) -> None:
        for sid in h.presence.sids_for(login):
            socketio.emit(event, payload, to=sid)

    def emit_group(gid: str, event: str, payload: dict, skip_sid=None) -> None:
        """The ONLY way group content leaves the server: to the group's room.
        Anyone who has dropped off the allowlist is taken out of the group
        (and its room) first."""
        for login in db.g_member_logins(gid):
            if not allow.is_allowed(login):
                remove_member(gid, login, "removed")
        socketio.emit(event, payload, to=room_of(gid), skip_sid=skip_sid)

    def check_member(login: str, gid, *, write: bool = False):
        """(group row, error). THE gate: valid id, group exists, login is a
        current member. Everything else gets the same "not_found"."""
        if not isinstance(gid, str) or not GROUP_ID.fullmatch(gid):
            return None, "not_found"
        g = db.g_get(gid)
        if g is None or db.g_member(gid, login) is None:
            return None, "not_found"
        if write and not h.rules_ok(login):
            return None, "rules"
        return g, None

    def member(data, *, write: bool = False):
        """Returns (login, group, error) for the current socket."""
        login = h.current_login()
        if not login:
            return None, None, "not_invited"
        gid = data.get("group") if isinstance(data, dict) else None
        g, err = check_member(login, gid, write=write)
        return login, g, err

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
        """[{author uid, envelope}] for one message's encrypted votes or
        reactions. Envelopes go out whole: the signature covers the
        recipient list, so a reader needs every entry to verify it."""
        return [{"author": h.uid(lg), "envelope": h.envelope(env)}
                for lg, env in (extras_of_msg or {}).get(kind, []) if allow.is_allowed(lg)]

    def msg_payload(row, extras_of_msg=None) -> dict:
        gid = row["group_id"]
        common = {"sealed_votes": sealed(extras_of_msg, "vote"),
                  "sealed_reactions": sealed(extras_of_msg, "react")}
        if row["kind"] == "enc":
            # end-to-end encrypted: the envelope goes out as stored; the server
            # knows no body and no reply target (both are inside it)
            return {
                "id": row["id"], "group": gid, "author": h.uid(row["author_login"]),
                "name": h.display_name(row["author_login"], row["display_name"], row["nickname"]),
                "kind": "enc", "envelope": h.envelope(row["body"]), "data": extras.loads(row["data"]),
                "votes": {}, "body": "", "created_at": row["created_at"], "expires_at": row["expires_at"],
                "reply_to": None, "reply": None, "reactions": {}, **common,
                **({"opened": [h.uid(lg) for lg in db.viewonce_opened("g:" + gid, row["id"])]}
                   if extras.att_kind(row) == "viewonce" else {}),
            }
        return {**common,
            "id": row["id"], "group": gid, "author": h.uid(row["author_login"]),
            "name": h.display_name(row["author_login"], row["display_name"], row["nickname"]),
            "kind": row["kind"], "data": extras.loads(row["data"]), "votes": {},
            "body": row["body"], "created_at": row["created_at"], "expires_at": row["expires_at"],
            "reply_to": row["reply_to"], "reply": reply_payload(row), "reactions": {},
        }

    def joined_at(gid: str, login: str) -> int:
        m = db.g_member(gid, login)
        return m["joined_at"] if m else 1 << 62

    def header(g, login: str) -> dict:
        m = db.g_member(g["id"], login)
        return {"id": g["id"], "name": g["name"], "emoji": g["emoji"],
                "members": len(db.g_member_logins(g["id"])),
                "owner": g["owner_login"] == login, "muted": bool(m and m["muted"]),
                # "Messages sent before you joined aren't visible to you."
                "joined_later": bool(m and m["joined_at"] > g["created_at"])}

    def members_payload(g) -> list[dict]:
        return [{"uid": h.uid(r["login"]), "name": h.display_name(r["login"], r["display_name"], r["nickname"]),
                 "owner": r["login"] == g["owner_login"], "is_bot": h.is_bot(r["login"])}
                for r in db.g_members(g["id"]) if allow.is_allowed(r["login"])]

    def notify_members(gid: str, actor: str) -> None:
        """Zero-content push to members who haven't muted this group."""
        h.notify("chat", actor, [r["login"] for r in db.g_members(gid) if not r["muted"]])

    def add_and_emit(gid: str, login: str, kind: str, body: str, data, reply_to=None, attachment=None,
                     lifetime=None, push=True):
        row = db.g_add_message(gid, login, body, lifetime or cfg.message_lifetime_seconds, reply_to=reply_to,
                               kind=kind, data=extras.dumps(data) if data is not None else None,
                               attachment=attachment)
        if row is None:
            return None
        emit_group(gid, "g_message", msg_payload(row))
        if push:
            notify_members(gid, login)
        return row

    def system_line(gid: str, actor: str, text: str) -> None:
        """"Sam joined", "Jordan was removed", ...: expires like messages."""
        add_and_emit(gid, actor, "system", text, None, push=False)

    def changed(gid: str) -> None:
        """Content-free nudge: name, emoji or members changed; refetch g_info."""
        emit_group(gid, "g_changed", {"group": gid})

    def remove_member(gid: str, login: str, how: str) -> dict:
        """how: 'left' or 'removed'. Cuts the person off FIRST (their sockets
        leave the room), then updates the group and tells the others."""
        name = name_of(login)
        leave(login, gid)
        res = db.g_remove_member(gid, login)
        if not res["removed"]:
            return res
        to_user(login, "g_gone", {"group": gid, "reason": how})
        with typing_lock:
            typing_last.pop((login, gid), None)
        if res["deleted"]:
            server.close_room(room_of(gid), namespace="/")
            h.wake_sweeper()   # its attachments leave the disk now
            log.info("A group was deleted (its last member left)")
            return res
        system_line(gid, login, name + (" left" if how == "left" else " was removed"))
        if res["new_owner"]:
            system_line(gid, res["new_owner"], name_of(res["new_owner"]) + " is now the owner")
        changed(gid)
        return res

    def can_invite(inviter: str, target: str | None) -> str | None:
        if target is None or not allow.is_allowed(target):
            return "not_allowed"
        if target == inviter:
            return "self"
        if h.is_bot(target) and not h.is_admin(inviter):
            return "not_allowed"   # only the admin can invite Orbit Bot
        a, b = db.dm_block_state(inviter, target)
        if a or b:
            return "blocked"   # either direction; the inviter isn't told which
        return None

    def invite_many(g, inviter: str, uids) -> tuple[int, dict]:
        sent, errors = 0, {}
        for raw in uids[:MAX_INVITES_PER_CALL]:
            if not isinstance(raw, str):
                continue
            target = h.login_for_uid(raw)
            err = can_invite(inviter, target)
            inv = None
            if err is None:
                inv, err = db.g_invite(g["id"], inviter, target, INVITE_LIFETIME_S, cfg.group_max_members)
            if err:
                errors[raw] = err
                continue
            sent += 1
            to_user(target, "g_invites_changed", {})      # content-free nudge
            h.notify("invite", inviter, [target])          # "New group invite", nothing else
        if sent:
            h.wake_sweeper()   # so expired invites are cleaned up on time
        return sent, errors

    # ---- connect / removal ------------------------------------------------

    def on_connect(login: str, sid: str) -> None:
        """Join this socket to the rooms of the login's current groups
        (found by login, so the membership check is the query itself)."""
        for gid in db.g_groups_of(login):
            server.enter_room(sid, room_of(gid), namespace="/")

    def on_user_removed(login: str) -> None:
        """Taken off the Orbit allowlist: out of every group, and every
        pending invite they sent or received is deleted."""
        for gid in db.g_groups_of(login):
            remove_member(gid, login, "removed")
        for other in db.g_delete_invites_of(login):
            to_user(other, "g_invites_changed", {})   # content-free: their card is gone

    # ---- the Chats list and invites ---------------------------------------

    @socketio.on("g_list")
    def on_g_list(*_args):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        invites = [{
            # what the invite card shows, and nothing else: no group id, no members
            "id": r["id"], "name": r["name"], "emoji": r["emoji"], "members": r["members"],
            "inviter": h.uid(r["inviter_login"]),
            "inviter_is_bot": h.is_bot(r["inviter_login"]),
            "inviter_name": h.display_name(r["inviter_login"], r["i_display_name"], r["i_nickname"]),
            "created_at": r["created_at"], "expires_at": r["expires_at"],
        } for r in db.g_invites_for(login)]
        groups = []
        for r in db.g_list(login):
            last = None
            if r["last_id"]:
                body, enc = r["last_body"], {}
                if r["last_kind"] == "enc":
                    # the phone decrypts its own preview
                    body, enc = "", {"envelope": h.envelope(r["last_body"]),
                                     "data": extras.loads(r["last_data"])}
                elif len(body) > PREVIEW_CHARS:
                    body = body[:PREVIEW_CHARS].rstrip() + "\u2026"
                last = {"id": r["last_id"], "author": h.uid(r["last_author"]), "kind": r["last_kind"],
                        "body": body, "created_at": r["last_created"], "expires_at": r["last_expires"], **enc}
            groups.append({"id": r["id"], "name": r["name"], "emoji": r["emoji"], "members": r["members"],
                           "owner": r["owner_login"] == login, "muted": bool(r["muted"]),
                           "unread": bool(r["unread"]), "activity": r["activity"], "last": last})
        return {"ok": True, "invites": invites, "groups": groups}

    @socketio.on("g_create")
    def on_g_create(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        if not isinstance(data, dict):
            return {"ok": False, "error": "bad_request"}
        if not h.rules_ok(login):
            return {"ok": False, "error": "rules"}
        name, emoji = clean_name(data.get("name")), clean_emoji(data.get("emoji"))
        if name is None:
            return {"ok": False, "error": "bad_name"}
        if emoji is None:
            return {"ok": False, "error": "bad_emoji"}
        uids = data.get("uids", [])
        if not isinstance(uids, list):
            return {"ok": False, "error": "bad_request"}
        if not h.limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        g, err = db.g_create(login, name, emoji, cfg.max_groups_per_user)
        if err:
            return {"ok": False, "error": err}
        join(login, g["id"])
        system_line(g["id"], login, name_of(login) + " created the group")
        sent, errors = invite_many(g, login, uids)
        return {"ok": True, "group": header(g, login), "invited": sent, "errors": errors}

    @socketio.on("g_candidates")
    def on_g_candidates(data):
        """People a member can invite: on the guest list, not already in or
        invited, and no block either way."""
        login, g, err = member(data)
        if err:
            return {"ok": False, "error": err}
        out_of_reach = set(db.g_member_logins(g["id"])) | db.g_pending_invitees(g["id"])
        logins = set(allow.logins()) | ({cfg.admin_login} if cfg.admin_login else set())
        if allow.bot_login and h.is_admin(login):
            logins.add(allow.bot_login)   # only the admin can invite Orbit Bot
        online = set(h.presence.online_logins())
        users = [{"uid": h.uid(lg), "name": name_of(lg), "online": lg in online, "is_bot": h.is_bot(lg)}
                 for lg in logins if lg not in out_of_reach and can_invite(login, lg) is None]
        users.sort(key=lambda u: u["name"].lower())
        return {"ok": True, "users": users}

    @socketio.on("g_invite")
    def on_g_invite(data):
        login, g, err = member(data, write=True)
        if err:
            return {"ok": False, "error": err}
        uids = data.get("uids")
        if not isinstance(uids, list) or not uids:
            return {"ok": False, "error": "bad_request"}
        if not h.limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        sent, errors = invite_many(g, login, uids)
        if not sent:
            return {"ok": False, "error": next(iter(errors.values()), "bad_request"), "errors": errors}
        return {"ok": True, "invited": sent, "errors": errors}

    def invite_arg(data) -> str | None:
        v = data.get("invite") if isinstance(data, dict) else None
        return v if isinstance(v, str) and INVITE_ID.fullmatch(v) else None

    @socketio.on("g_invite_accept")
    def on_g_invite_accept(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        inv = invite_arg(data)
        if inv is None:
            return {"ok": False, "error": "not_found"}
        if not h.rules_ok(login):
            return {"ok": False, "error": "rules"}
        g, err = db.g_accept_invite(inv, login, cfg.group_max_members, cfg.max_groups_per_user)
        if err:
            return {"ok": False, "error": err}
        join(login, g["id"])   # only now: after the membership row exists
        system_line(g["id"], login, name_of(login) + " joined")
        changed(g["id"])
        return {"ok": True, "group": header(g, login)}

    @socketio.on("g_invite_decline")
    def on_g_invite_decline(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        inv = invite_arg(data)
        if inv is None or not db.g_decline_invite(inv, login):
            return {"ok": False, "error": "not_found"}
        return {"ok": True}   # nobody else is told

    # ---- inside a group ----------------------------------------------------

    @socketio.on("g_info")
    def on_g_info(data):
        login, g, err = member(data)
        if err:
            return {"ok": False, "error": err}
        return {"ok": True, "group": header(g, login), "members": members_payload(g)}

    @socketio.on("g_history")
    def on_g_history(data):
        login, g, err = member(data)
        if err:
            return {"ok": False, "error": err}
        join(login, g["id"], sids=[request.sid])   # after the membership check
        since = joined_at(g["id"], login)   # nothing from before they joined
        ex = db.g_extras_for(g["id"], since)
        return {
            "ok": True, "group": header(g, login),
            "messages": [msg_payload(r, ex.get(r["id"]))
                         for r in db.g_history(g["id"], cfg.history_limit, since)],
            "seen": {h.uid(lg): mid for lg, mid in db.g_seen_map(g["id"]).items() if allow.is_allowed(lg)},
        }

    def add_encrypted(g, login: str, data, msg_type: str, fuse=None):
        """Shared by g_send (text, attachments) and g_post (poll, plan): an
        envelope only, addressed to exactly the current members' active
        devices. An attachment message also names its finished encrypted
        upload (`att`), which must be the sender's, for THIS group, and not
        sent before."""
        if "body" in data or "question" in data or "title" in data:
            return None, "encryption_required"
        attachment = None
        meta = {"type": msg_type}
        if msg_type == "attachment":
            attachment, meta, err = h.claim_attachment(login, "g:" + g["id"], data.get("att"))
            if err:
                return None, err
        text, err = h.check_envelope(data.get("envelope"), g["id"], login, "group", None)
        if err:
            return None, err
        if not h.limiter.allow(login):   # the same budget as DMs
            return None, "rate_limited"
        meta = {**meta, **({"fuse": fuse} if fuse else {})}
        try:
            row = add_and_emit(g["id"], login, "enc", text, meta, lifetime=fuse, attachment=attachment)
        except AttachmentClaimError:
            return None, "bad_attachment"
        return row, None if row is not None else "not_found"

    @socketio.on("g_send")
    def on_g_send(data):
        """Group text is end-to-end encrypted (Phase E2): the only thing
        accepted is an envelope. The short fuse stays server-visible so the
        message is deleted on time."""
        login, g, err = member(data, write=True)
        if err:
            return {"ok": False, "error": err}
        try:
            fuse = extras.fuse_seconds(data.get("fuse"), cfg.message_lifetime_seconds)
        except extras.Invalid as e:
            return {"ok": False, "error": str(e)}
        row, err = add_encrypted(g, login, data, "attachment" if "att" in data else "text", fuse)
        if err:
            return {"ok": False, "error": err}
        with typing_lock:
            typing_last.pop((login, g["id"]), None)
        if fuse:
            h.wake_sweeper()   # so it's deleted on time
        emit_group(g["id"], "g_seen", {"group": g["id"], "uid": h.uid(login), "id": row["id"]})
        return {"ok": True, "id": row["id"]}

    def can_read(login: str, gid: str) -> bool:
        return check_member(login, gid)[1] is None

    def can_write(login: str, gid: str) -> str | None:
        return check_member(login, gid, write=True)[1]

    @socketio.on("g_post")
    def on_g_post(data):
        """An encrypted poll or plan, or a dice roll (made on the server, so
        it stays server-made plaintext: nobody can cheat)."""
        login, g, err = member(data, write=True)
        if err:
            return {"ok": False, "error": err}
        kind = data.get("type")
        if kind in ("poll", "plan"):
            row, err = add_encrypted(g, login, data, kind)
            if err:
                return {"ok": False, "error": err}
            return {"ok": True, "id": row["id"]}
        if kind != "dice":
            return {"ok": False, "error": "bad_request"}
        try:
            kind, body, payload = extras.build(kind, data)
        except extras.Invalid as e:
            return {"ok": False, "error": str(e)}
        if not h.limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        row = add_and_emit(g["id"], login, kind, body, payload)
        if row is None:
            return {"ok": False, "error": "not_found"}
        return {"ok": True, "id": row["id"]}

    def put_extra(data, kind: str):
        """g_vote / g_react: {group, target, envelope}. ONE encrypted vote or
        reaction per (message, person), replacing their last one. The server
        can't read it; it checks the envelope names this group and target and
        is addressed to every current member's devices."""
        login, g, err = member(data, write=True)
        if err:
            return {"ok": False, "error": err}
        if "choice" in data or "emoji" in data:
            return {"ok": False, "error": "encryption_required"}
        target = msg_id_arg(data, "target")
        if target is None:
            return {"ok": False, "error": "bad_request"}
        text, err = h.check_envelope(data.get("envelope"), g["id"], login, kind, target)
        if err:
            return {"ok": False, "error": err}
        if not h.react_limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        _row, err = db.g_put_extra(g["id"], target, login, kind, text,
                                   extras.vote_target_check if kind == "vote" else extras.react_target_check,
                                   since=joined_at(g["id"], login))
        if err:
            return {"ok": False, "error": err}
        emit_group(g["id"], "g_extra", {"group": g["id"], "id": target, "kind": kind, "author": h.uid(login),
                                        "envelope": json.loads(text)})
        return {"ok": True}

    @socketio.on("g_vote")
    def on_g_vote(data):
        return put_extra(data, "vote")

    @socketio.on("g_react")
    def on_g_react(data):
        return put_extra(data, "react")

    @socketio.on("g_poll_close")
    def on_g_poll_close(data):
        """Closing stays a server-side flag (author only): no more votes."""
        login, g, err = member(data)
        if err:
            return {"ok": False, "error": err}
        msg_id = msg_id_arg(data)
        row = db.g_get_message(g["id"], msg_id) if msg_id else None
        if row is None:
            return {"ok": False, "error": "not_found"}
        if row["author_login"] != login:
            return {"ok": False, "error": "forbidden"}
        new = extras.closed_poll(row["kind"], row["data"])
        if new is None:
            return {"ok": False, "error": "bad_request"}
        db.g_set_message_data(g["id"], msg_id, new)
        emit_group(g["id"], "g_message_data", {"group": g["id"], "id": msg_id, "data": extras.loads(new)})
        return {"ok": True}

    @socketio.on("g_typing")
    def on_g_typing(data):
        login, g, err = member(data, write=True)
        if err:
            return
        key = (login, g["id"])
        t = time.monotonic()
        with typing_lock:
            if t - typing_last.get(key, 0.0) < TYPING_MIN_INTERVAL:
                return
            typing_last[key] = t
        emit_group(g["id"], "g_typing", {"group": g["id"], "uid": h.uid(login), "name": name_of(login)},
                   skip_sid=request.sid)

    @socketio.on("g_seen")
    def on_g_seen(data):
        login, g, err = member(data)
        if err:
            return {"ok": False, "error": err}
        msg_id = msg_id_arg(data)
        if msg_id is None:
            return {"ok": False, "error": "bad_request"}
        if db.g_set_read(g["id"], login, msg_id):
            emit_group(g["id"], "g_seen", {"group": g["id"], "uid": h.uid(login), "id": msg_id})
        return {"ok": True}

    def viewonce_recipients(gid: str, key: str, author: str) -> set[str]:
        """Members at the time it was sent (who are still members)."""
        row = db.g_get_message(gid, key)
        if row is None:
            return set()
        return {r["login"] for r in db.g_members(gid) if r["joined_at"] <= row["created_at"]} - {author}

    @socketio.on("g_viewonce_open")
    def on_g_viewonce_open(data):
        login, g, err = member(data)
        if err:
            return {"ok": False, "error": err}
        msg_id = msg_id_arg(data)
        row = db.g_get_message(g["id"], msg_id) if msg_id else None
        if row is None or extras.att_kind(row) != "viewonce":
            return {"ok": False, "error": "not_found"}
        if login != row["author_login"] and login not in viewonce_recipients(g["id"], msg_id, row["author_login"]):
            return {"ok": False, "error": "not_found"}   # joined after it was sent
        token, err = h.viewonce_token(login, "g:" + g["id"], msg_id, row["author_login"])
        if err:
            return {"ok": False, "error": err}
        return {"ok": True, "url": "/v/" + token}

    def viewonce_opened(gid: str, msg_id: str, logins: list[str]) -> None:
        if db.g_get(gid) is not None:
            emit_group(gid, "g_viewonce_opened", {"group": gid, "id": msg_id, "opened": [h.uid(lg) for lg in logins]})

    @socketio.on("g_report")
    def on_g_report(data):
        login, g, err = member(data)
        if err:
            return {"ok": False, "error": err}
        msg_id = msg_id_arg(data)
        msg = db.g_get_message(g["id"], msg_id, joined_at(g["id"], login)) if msg_id else None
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
            att, err = h.report_attachment("g:" + g["id"], msg, data)
            if err:
                return {"ok": False, "error": err}
        if db.dm_add_report(login, msg, cfg.message_lifetime_seconds, source="group", provided_body=provided, att=att):
            h.admin_nudge()
        log.info("A group message was reported to the admin")
        return {"ok": True}

    # ---- membership and owner controls --------------------------------------

    @socketio.on("g_mute")
    def on_g_mute(data):
        login, g, err = member(data)
        if err:
            return {"ok": False, "error": err}
        muted = data.get("muted")
        if not isinstance(muted, bool):
            return {"ok": False, "error": "bad_request"}
        db.g_set_muted(g["id"], login, muted)
        return {"ok": True, "muted": muted}

    @socketio.on("g_leave")
    def on_g_leave(data):
        login, g, err = member(data)
        if err:
            return {"ok": False, "error": err}
        res = remove_member(g["id"], login, "left")
        return {"ok": True, "deleted": res["deleted"]}

    @socketio.on("g_rename")
    def on_g_rename(data):
        login, g, err = member(data, write=True)
        if err:
            return {"ok": False, "error": err}
        if g["owner_login"] != login:
            return {"ok": False, "error": "forbidden"}
        name, emoji = clean_name(data.get("name")), clean_emoji(data.get("emoji"))
        if name is None:
            return {"ok": False, "error": "bad_name"}
        if emoji is None:
            return {"ok": False, "error": "bad_emoji"}
        if name == g["name"] and emoji == g["emoji"]:
            return {"ok": True}
        db.g_rename(g["id"], name, emoji)
        if name != g["name"]:
            system_line(g["id"], login, name_of(login) + " renamed the group to \u201c" + name + "\u201d")
        else:
            system_line(g["id"], login, name_of(login) + " changed the group emoji")
        changed(g["id"])
        return {"ok": True}

    @socketio.on("g_remove")
    def on_g_remove(data):
        login, g, err = member(data, write=True)
        if err:
            return {"ok": False, "error": err}
        if g["owner_login"] != login:
            return {"ok": False, "error": "forbidden"}
        raw = data.get("uid")
        target = h.ids.login_for(raw, db.g_member_logins(g["id"])) if isinstance(raw, str) else None
        if target is None:
            return {"ok": False, "error": "not_found"}
        if target == login:
            return {"ok": False, "error": "self"}   # the owner leaves with g_leave
        remove_member(g["id"], target, "removed")
        return {"ok": True}

    @socketio.on("g_delete")
    def on_g_delete(data):
        login, g, err = member(data)
        if err:
            return {"ok": False, "error": err}
        if g["owner_login"] != login:
            return {"ok": False, "error": "forbidden"}
        logins = db.g_member_logins(g["id"])
        for lg in logins:
            leave(lg, g["id"])
        db.g_delete(g["id"])   # messages, reactions, votes, reads, invites cascade
        server.close_room(room_of(g["id"]), namespace="/")
        for lg in logins:
            to_user(lg, "g_gone", {"group": g["id"], "reason": "deleted"})
        h.wake_sweeper()   # its attachments leave the disk now
        log.info("A group was deleted by its owner")
        return {"ok": True}

    def delete_reported(msg_id: str) -> None:
        """Admin acting on a report: delete that ONE message. The admin never
        learns which group it was in."""
        gid = db.g_delete_message(msg_id)
        if gid:
            emit_group(gid, "g_removed", {"group": gid, "ids": [msg_id], "reason": "deleted"})

    # ---- expiry ---------------------------------------------------------------

    def sweep() -> None:
        gone, invites = db.g_delete_expired()
        for gid, ids in gone.items():
            socketio.emit("g_removed", {"group": gid, "ids": ids, "reason": "expired"}, to=room_of(gid))
        if gone:
            log.info("Expired %d group message(s)", sum(len(v) for v in gone.values()))
        if invites:
            log.info("Expired %d group invite(s)", invites)
        # allowlist edits made by hand: out of every group, invites gone
        for login in db.g_all_member_logins() | db.g_invite_logins():
            if not allow.is_allowed(login):
                on_user_removed(login)
        with typing_lock:
            cutoff = time.monotonic() - 60
            for k in [k for k, v in typing_last.items() if v < cutoff]:
                del typing_last[k]

    return type("Groups", (), {
        "member": staticmethod(member), "on_connect": staticmethod(on_connect), "on_user_removed": staticmethod(on_user_removed),
        "sweep": staticmethod(sweep),
        "can_read": staticmethod(can_read), "can_write": staticmethod(can_write),
        "viewonce_recipients": staticmethod(viewonce_recipients),
        "viewonce_opened": staticmethod(viewonce_opened), "delete_reported": staticmethod(delete_reported),
    })()
