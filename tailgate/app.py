"""Orbit (internally: tailgate): private, invite-only group chats and DMs behind Tailscale."""

from __future__ import annotations

import functools
import json
import logging
import re
import threading
import time
from collections import defaultdict, deque
from types import SimpleNamespace

from flask import Flask, abort, g, jsonify, render_template, request
from flask_socketio import SocketIO, disconnect, emit

from . import identity
from .allowlist import Allowlist, normalize
from .config import Config
from .db import Database, now_ms
from .rules import Rules
from . import calls as callsmod, docs, dms, e2ee as e2eemod, extras, groups as groupsmod, push as pushmod, uploads_api
from .keys import UserIds

log = logging.getLogger("tailgate")

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_EXCESS_NEWLINES = re.compile(r"\n{4,}")
_WS = re.compile(r"\s+")

# Fixed reaction set. Order here is the display order.
REACTIONS = ["\U0001F525", "\U0001F602", "\U0001F62E", "\u2764\ufe0f", "\U0001F44D", "\U0001F44E"]  # fire joy wow heart up down
# The everyone room's events. It's gone (Phase 9): they're refused, never broadcast.
GONE_EVENTS = ("send", "post", "vote", "poll_close", "viewonce_open", "react", "typing", "seen")

# Orbit Bot (tools/orbit-bot) may use ONLY these Socket.IO events. Deny by
# default: anything not listed (stories, files, calls, creating groups,
# inviting, reactions, votes, polls, reports, push, nickname, blocks, admin)
# is refused with "not_allowed" before its handler runs.
BOT_EVENTS = frozenset({
    "agree_rules", "visibility",
    "device_register", "prekeys_upload", "device_list", "device_remove",
    "keys_for", "g_keys_for",
    "dm_list", "dm_open", "dm_history", "dm_send", "dm_seen", "dm_viewonce_open",
    "g_list", "g_info", "g_history", "g_send", "g_seen", "g_viewonce_open",
    "g_invite_accept", "g_invite_decline", "g_leave",
})
# ... and only these HTTP routes (GET only): reading attachment ciphertext
# (and a view-once one, by its one-time token).
BOT_HTTP_PREFIXES = ("/a/", "/v/")


def clean_body(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _CTRL.sub("", text)
    text = _EXCESS_NEWLINES.sub("\n\n\n", text)
    return text.strip()


def clean_nickname(text: str, max_len: int) -> str:
    text = _CTRL.sub("", text)
    text = _WS.sub(" ", text).strip()
    return text[:max_len]


class Presence:
    """Who is connected, by Socket.IO session id."""

    def __init__(self):
        self._lock = threading.Lock()
        self.sid_login: dict[str, str] = {}
        self.login_sids: dict[str, set[str]] = defaultdict(set)

    def add(self, sid: str, login: str) -> None:
        with self._lock:
            self.sid_login[sid] = login
            self.login_sids[login].add(sid)

    def remove(self, sid: str) -> None:
        with self._lock:
            login = self.sid_login.pop(sid, None)
            if login:
                self.login_sids[login].discard(sid)
                if not self.login_sids[login]:
                    del self.login_sids[login]

    def login_for(self, sid: str) -> str | None:
        with self._lock:
            return self.sid_login.get(sid)

    def sids_for(self, login: str) -> list[str]:
        with self._lock:
            return list(self.login_sids.get(login, ()))

    def online_logins(self) -> list[str]:
        with self._lock:
            return sorted(self.login_sids)


class RateLimiter:
    def __init__(self, count: int, window: float):
        self.count, self.window = count, window
        self._lock = threading.Lock()
        self._hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        t = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and t - q[0] > self.window:
                q.popleft()
            if len(q) >= self.count:
                return False
            q.append(t)
            return True


def create_app(cfg: Config):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # Phase 2 uploads will get their own route/limit
    app.config["TEMPLATES_AUTO_RELOAD"] = False

    db = Database(cfg.db_path)
    allow = Allowlist(cfg.allowlist_file, cfg.admin_login,
                      identity.BOT_LOGIN if cfg.bot_enabled else "")
    presence = Presence()
    limiter = RateLimiter(cfg.rate_limit_count, cfg.rate_limit_window_seconds)
    react_limiter = RateLimiter(30, 10.0)
    report_limiter = RateLimiter(20, 3600.0)
    push_limiter = RateLimiter(10, 60.0)
    rules = Rules(cfg.rules_file, fallback_path=cfg.rules_file.parent / "rules.example.md")
    ids = UserIds(cfg.data_dir)
    uid = ids.uid   # logins never leave the server (except to the admin page)
    push = pushmod.Push(cfg, db, allow, presence)

    if not cfg.admin_login:
        log.warning("No admin_login configured; the admin page is disabled.")
    if cfg.bot_enabled:
        log.info("Orbit Bot is enabled ([bot] in config.toml)")
    if not cfg.public_origins:
        log.warning(
            "No public_origin configured; falling back to Socket.IO's same-origin check. "
            "Set [server] public_origin to your https://<host>.ts.net:10443 URL."
        )

    socketio = SocketIO(
        app,
        async_mode="threading",
        cors_allowed_origins=cfg.public_origins or None,
        max_http_buffer_size=128 * 1024,   # an 88 KB encrypted group envelope (64 KB in DMs) plus framing
        logger=False,
        engineio_logger=False,
    )

    # Orbit Bot: wrap every Socket.IO handler registered from here on, so
    # the bot can only reach BOT_EVENTS (checked before the handler runs).
    _socketio_on = socketio.on

    def _guarded_on(message, namespace=None):
        def deco(fn):
            if message in ("connect", "disconnect") or message in BOT_EVENTS:
                return _socketio_on(message, namespace)(fn)

            @functools.wraps(fn)
            def guarded(*args, **kwargs):
                if is_bot(presence.login_for(request.sid)):
                    return {"ok": False, "error": "not_allowed"}
                return fn(*args, **kwargs)
            _socketio_on(message, namespace)(guarded)
            return fn
        return deco

    socketio.on = _guarded_on   # on_event() goes through on() too

    # ---- helpers --------------------------------------------------------

    def is_bot(login: str | None) -> bool:
        return bool(login) and cfg.bot_enabled and login == identity.BOT_LOGIN

    def display_name(login: str, name: str | None, nickname: str | None) -> str:
        return nickname or name or login.split("@", 1)[0]

    def rx_uids(reactions: dict | None) -> dict:
        """{emoji: [login, ...]} -> {emoji: [uid, ...]}"""
        return {e: [uid(lg) for lg in logins] for e, logins in (reactions or {}).items()}

    def known_logins() -> set[str]:
        """Everyone currently allowed in. Removed users are never sent to clients."""
        out = set(allow.logins())
        if cfg.admin_login:
            out.add(cfg.admin_login)
        if cfg.bot_enabled:
            out.add(identity.BOT_LOGIN)
        return out

    def login_for_uid(value) -> str | None:
        return ids.login_for(value, known_logins())

    def rules_ok(login: str) -> bool:
        u = db.get_user(login)
        return bool(u) and u["rules_version"] >= cfg.rules_version

    def presence_payload() -> dict:
        people = []
        for login in presence.online_logins():
            u = db.get_user(login)
            if not allow.is_allowed(login):
                continue
            people.append({"uid": uid(login), "is_bot": is_bot(login),
                           "name": display_name(login, u["display_name"] if u else "", u["nickname"] if u else None)})
        people.sort(key=lambda p: p["name"].lower())
        # `people` (opaque uid + name) lets the online list start a DM. The
        # bot is listed (with its badge) but never counted as online.
        humans = [p for p in people if not p["is_bot"]]
        return {"count": len(humans), "names": [p["name"] for p in humans], "people": people}

    def broadcast_presence() -> None:
        socketio.emit("presence", presence_payload())

    def is_admin(login: str | None) -> bool:
        return bool(cfg.admin_login) and login == cfg.admin_login

    # ---- HTTP -----------------------------------------------------------

    @app.before_request
    def gate():
        if request.path.startswith("/static/") or request.path in ("/healthz", "/favicon.ico", "/sw.js"):
            return None
        if request.path.startswith("/socket.io"):
            return None  # checked in the Socket.IO connect handler
        ident, why = identity.resolve(request.headers, cfg)
        if why == "bot_forbidden":
            return render_template("gate.html", kind="forbidden"), 403
        if ident is None:
            return (
                render_template("gate.html", kind="missing", headers=identity.header_names(request.headers)),
                401,
            )
        if not allow.is_allowed(ident.login):
            return render_template("gate.html", kind="not_invited", login=ident.login), 403
        if is_bot(ident.login) and not (request.method == "GET" and request.path.startswith(BOT_HTTP_PREFIXES)):
            return jsonify({"ok": False, "error": "not_allowed"}), 403
        g.ident = ident
        return None

    @app.after_request
    def security_headers(resp):
        connect_src = ["'self'"]
        origins = cfg.public_origins or [f"https://{request.host}"]
        for o in origins:
            if o.startswith("https://"):
                connect_src.append("wss://" + o[len("https://"):])
            elif o.startswith("http://"):
                connect_src.append("ws://" + o[len("http://"):])
        # Upload responses set their own, stricter CSP (with sandbox).
        resp.headers.setdefault("Content-Security-Policy", (
            "default-src 'none'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data: blob:; "   # blob: decrypted attachments (Phase E3)
            "media-src 'self' blob:; "
            "font-src 'self'; "
            "manifest-src 'self'; "
            "worker-src 'self'; "
            f"connect-src {' '.join(connect_src)}; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        ))
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        # microphone for voice messages, this origin only; nothing else changes
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(self), geolocation=(), payment=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if not request.path.startswith("/static/") and request.path != "/sw.js":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    # What's new (CHANGELOG.md) and "What Orbit can and can't see" (the
    # README's encryption section): read once at startup, served as data.
    changelog = docs.load_changelog()
    app_version = max((c["version"] for c in changelog), default=0)
    about_text = docs.load_about()

    @app.get("/")
    def index():
        u = db.get_user(g.ident.login)
        needs_rules = not u or u["rules_version"] < cfg.rules_version
        return render_template("index.html", me=g.ident, is_admin=is_admin(g.ident.login),
                               rules=rules.blocks(), needs_rules=needs_rules,
                               require_standalone=cfg.require_standalone, app_version=app_version)

    @app.get("/api/changelog")
    def api_changelog():
        resp = jsonify(changelog)
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    @app.get("/api/about-encryption")
    def api_about():
        resp = app.response_class(about_text, mimetype="text/plain")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    @app.get("/admin")
    def admin():
        if not is_admin(g.ident.login):
            abort(403)
        return render_template("admin.html", me=g.ident)

    @app.get("/sw.js")
    def service_worker():
        # Served from the root so its scope can be "/". Contains no user data,
        # like the rest of /static/, so it skips the identity gate.
        resp = app.send_static_file("js/sw.js")
        resp.headers["Content-Type"] = "application/javascript; charset=utf-8"
        resp.headers["Cache-Control"] = "no-cache"
        resp.headers["Service-Worker-Allowed"] = "/"
        return resp

    @app.get("/healthz")
    def healthz():
        return "ok\n", 200, {"Content-Type": "text/plain"}

    @app.get("/favicon.ico")
    def favicon():
        return app.send_static_file("icons/icon-192.png")

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("gate.html", kind="forbidden"), 403

    # ---- Socket.IO ------------------------------------------------------

    def current_login() -> str | None:
        """Login for this socket, re-checked against the allowlist on every
        event so removals take effect immediately."""
        login = presence.login_for(request.sid)
        if not login or not allow.is_allowed(login):
            disconnect()
            return None
        return login

    @socketio.on("connect")
    def on_connect(auth=None):
        ident, why = identity.resolve(request.headers, cfg)
        if why == "bot_forbidden":
            raise ConnectionRefusedError("forbidden")
        if ident is None:
            raise ConnectionRefusedError("no_identity")
        if not allow.is_allowed(ident.login):
            raise ConnectionRefusedError("not_invited")
        db.touch_user(ident.login, ident.name)
        presence.add(request.sid, ident.login)
        push.socket_connected(request.sid)
        dm.on_connect(ident.login, request.sid)    # rooms of this user's own conversations
        grp.on_connect(ident.login, request.sid)   # rooms of this user's current groups
        calls.on_connect(ident.login, request.sid)  # still ringing? this socket rings too
        u = db.get_user(ident.login)
        allowed = known_logins()
        emit("hello", {
            "me": {
                "uid": uid(ident.login),
                "name": display_name(ident.login, u["display_name"], u["nickname"]),
                "tailscale_name": ident.fallback_name,
                "nickname": u["nickname"] or "",
                "is_admin": is_admin(ident.login),
                "is_bot": is_bot(ident.login),
                "rules_ok": u["rules_version"] >= cfg.rules_version,
            },
            "calls": cfg.calls_enabled,   # a flag only: TURN details come during a call
            "rules_version": cfg.rules_version,
            "reactions": REACTIONS,
            "users": {uid(r["login"]): display_name(r["login"], r["display_name"], r["nickname"])
                      for r in db.all_users() if r["login"] in allowed},
            # who of `users` is Orbit Bot (the app shows a "bot" badge)
            "bots": [uid(identity.BOT_LOGIN)] if cfg.bot_enabled else [],
            # only Orbit Bot is told who the admin is: it answers only them by default
            **({"admin": uid(cfg.admin_login)} if is_bot(ident.login) else {}),
            "server_now": now_ms(),
            "version": app_version,
            "lifetime_ms": cfg.message_lifetime_seconds * 1000,
            "max_length": cfg.max_message_length,
            "max_nickname": cfg.max_nickname_length,
            # included here because a socket isn't in the broadcast room
            # until its connect handler returns
            "presence": presence_payload(),
        })
        broadcast_presence()

    @socketio.on("disconnect")
    def on_disconnect(*_args):
        calls.on_disconnect(presence.login_for(request.sid), request.sid)   # starts the reconnect grace
        presence.remove(request.sid)
        push.socket_gone(request.sid)
        broadcast_presence()

    def gone(*_args):
        """The everyone room is gone: nothing is stored or broadcast."""
        if not current_login():
            return {"ok": False, "error": "not_invited"}
        return {"ok": False, "error": "gone"}

    for _event in GONE_EVENTS:
        socketio.on_event(_event, gone)

    def viewonce_recipients(scope: str, key: str, author: str) -> set[str]:
        if scope.startswith("g:"):
            return grp.viewonce_recipients(scope[2:], key, author)
        conv = db.dm_get_conversation(scope)
        return {conv["user_a"], conv["user_b"]} - {author} if conv else set()

    def viewonce_opened(scope: str, key: str, logins: list[str]) -> None:
        if scope.startswith("g:"):
            grp.viewonce_opened(scope[2:], key, logins)
        elif scope != "main":
            dm.viewonce_opened(scope, key, logins)

    def admin_nudge() -> None:
        """A content-free nudge so an open admin page refreshes its reports."""
        if cfg.admin_login:
            for sid in presence.sids_for(cfg.admin_login):
                socketio.emit("reports_changed", {}, to=sid)

    @socketio.on("agree_rules")
    def on_agree_rules(data):
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        version = data.get("version") if isinstance(data, dict) else None
        if version != cfg.rules_version:
            return {"ok": False, "error": "stale"}  # rules changed since the page loaded
        db.set_rules_version(login, cfg.rules_version)
        return {"ok": True}

    @socketio.on("set_nickname")
    def on_set_nickname(data):
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        raw = data.get("nickname") if isinstance(data, dict) else None
        if not isinstance(raw, str):
            return {"ok": False, "error": "bad_request"}
        nick = clean_nickname(raw, cfg.max_nickname_length) or None
        db.set_nickname(login, nick)
        u = db.get_user(login)
        name = display_name(login, u["display_name"], u["nickname"])
        socketio.emit("user_updated", {"uid": uid(login), "name": name})
        broadcast_presence()
        return {"ok": True, "name": name, "nickname": nick or ""}

    # ---- web push ----

    def push_state(login: str, endpoint=None) -> dict:
        return {"ok": True, "public_key": push.public_key, "prefs": db.push_prefs(login),
                "subscribed": isinstance(endpoint, str) and db.push_has(login, endpoint)}

    @socketio.on("push_state")
    def on_push_state(data=None):
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        return push_state(login, data.get("endpoint") if isinstance(data, dict) else None)

    @socketio.on("push_subscribe")
    def on_push_subscribe(data):
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        if not isinstance(data, dict) or not isinstance(data.get("keys"), dict):
            return {"ok": False, "error": "bad_request"}
        endpoint, keys = data.get("endpoint"), data["keys"]
        if not pushmod.valid_endpoint(endpoint):
            return {"ok": False, "error": "bad_endpoint"}
        if not pushmod.valid_key(keys.get("p256dh"), 200) or not pushmod.valid_key(keys.get("auth"), 64):
            return {"ok": False, "error": "bad_request"}
        if not push_limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        db.push_add(login, endpoint, keys["p256dh"], keys["auth"])
        return push_state(login, endpoint)

    @socketio.on("push_unsubscribe")
    def on_push_unsubscribe(data):
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        endpoint = data.get("endpoint") if isinstance(data, dict) else None
        if isinstance(endpoint, str):
            db.push_delete_device(login, endpoint)
        return push_state(login)

    @socketio.on("push_prefs")
    def on_push_prefs(data):
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        if not isinstance(data, dict):
            return {"ok": False, "error": "bad_request"}
        prefs = {k: v for k, v in data.items() if k in ("dm", "chat", "story") and isinstance(v, bool)}
        return {"ok": True, "prefs": db.push_set_prefs(login, prefs)}

    @socketio.on("push_test")
    def on_push_test(*_args):
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        if not db.push_subscriptions_for(login):
            return {"ok": False, "error": "not_subscribed"}
        if not push.send_test(login):
            return {"ok": False, "error": "rate_limited"}
        return {"ok": True, "delay": pushmod.TEST_DELAY_SECONDS}

    @socketio.on("visibility")
    def on_visibility(data):
        if not current_login():
            return
        push.set_visible(request.sid, isinstance(data, dict) and data.get("visible") is True)

    # ---- admin events ----

    def require_admin() -> str | None:
        login = current_login()
        return login if is_admin(login) else None

    @socketio.on("admin_state")
    def on_admin_state(*_args):
        if not require_admin():
            return {"ok": False, "error": "forbidden"}
        online = set(presence.online_logins())
        return {
            "ok": True,
            "admin": cfg.admin_login,
            "allowlist": [{"login": lg, "online": lg in online} for lg in allow.logins()],
            **up.admin_payload(),
            **dm.admin_payload(),   # DM reports only; never conversations
        }

    @socketio.on("admin_delete")
    def on_admin_delete(data):
        """The everyone room is gone, and the admin can't browse groups: group
        messages reach the admin only through reports."""
        if not require_admin():
            return {"ok": False, "error": "forbidden"}
        return {"ok": False, "error": "gone"}

    @socketio.on("admin_remove_user")
    def on_admin_remove_user(data):
        if not require_admin():
            return {"ok": False, "error": "forbidden"}
        login = normalize(str(data.get("login", ""))) if isinstance(data, dict) else ""
        if not login or login == cfg.admin_login:
            return {"ok": False, "error": "bad_request"}
        if not allow.remove(login):
            return {"ok": False, "error": "not_found"}
        dm.on_user_removed(login)   # disconnects them, tells their DM partners, takes them out of every group
        push.forget_user(login)     # and their devices get no more pushes
        return {"ok": True}

    @socketio.on("admin_add_user")
    def on_admin_add_user(data):
        if not require_admin():
            return {"ok": False, "error": "forbidden"}
        login = str(data.get("login", "")) if isinstance(data, dict) else ""
        if not allow.add(login):
            return {"ok": False, "error": "invalid_or_exists"}
        return {"ok": True}

    # ---- files + stories ------------------------------------------------

    up = uploads_api.install(app, socketio, cfg, db, SimpleNamespace(
        display_name=display_name, rules_ok=rules_ok, is_admin=is_admin, is_bot=is_bot,
        current_login=current_login, presence=presence, uid=uid, limiter=limiter,
        login_for_uid=login_for_uid,
        notify_story=lambda login, audience: push.notify("story", login, audience),
        check_audience_envelope=lambda env, att_id, sender, audience, scope: e2ee.check_audience_envelope(
            env, att_id, sender, audience, scope),
        group_reader=lambda login, gid: grp.can_read(login, gid),
        group_writer=lambda login, gid: grp.can_write(login, gid),
        dm_reader=lambda login, conv_id: dm.can_read(login, conv_id),
        dm_writer=lambda login, conv_id: dm.can_write(login, conv_id),
        viewonce_recipients=viewonce_recipients,
        viewonce_opened=viewonce_opened,
    ))

    # ---- direct messages --------------------------------------------------

    dm = dms.install(socketio, cfg, db, allow, SimpleNamespace(
        display_name=display_name, rules_ok=rules_ok, is_admin=is_admin, is_bot=is_bot,
        current_login=current_login, require_admin=require_admin, presence=presence,
        limiter=limiter, react_limiter=react_limiter, report_limiter=report_limiter,
        clean_body=clean_body, reactions=REACTIONS,
        uid=uid, rx_uids=rx_uids, login_for_uid=login_for_uid, ids=ids,
        notify_dm=lambda actor, other: push.notify("dm", actor, [other]),
        forget_push=push.forget_user,
        wake_sweeper=lambda: wake_sweeper(),
        viewonce_token=up.issue_view_token,
        claim_attachment=up.claim, report_attachment=up.report_attachment,
        also_removed=lambda login: (grp.on_user_removed(login), e2ee.on_user_removed(login)),
        check_envelope=lambda env, conv, sender, other, **kw: e2ee.check_dm_envelope(env, conv, sender, other, **kw),
        group_delete_message=lambda msg_id: grp.delete_reported(msg_id),
        admin_nudge=admin_nudge,
        call_blocked=lambda a, b: calls.on_block(a, b),
        end_call=lambda login: calls.end_for_user(login, "removed"),
    ))

    # ---- invite-only groups -----------------------------------------------

    grp = groupsmod.install(socketio, cfg, db, allow, SimpleNamespace(
        display_name=display_name, rules_ok=rules_ok, current_login=current_login, presence=presence,
        is_admin=is_admin, is_bot=is_bot,
        limiter=limiter, react_limiter=react_limiter, report_limiter=report_limiter,
        clean_body=clean_body, reactions=REACTIONS,
        uid=uid, rx_uids=rx_uids, login_for_uid=login_for_uid, ids=ids,
        notify=push.notify,
        wake_sweeper=lambda: wake_sweeper(),
        viewonce_token=up.issue_view_token,
        claim_attachment=up.claim, report_attachment=up.report_attachment,
        admin_nudge=admin_nudge,
        check_envelope=lambda env, gid, sender, scope, target: e2ee.check_group_envelope(
            env, gid, sender, scope=scope, target=target),
        envelope=json.loads,
    ))

    # ---- end-to-end encryption: the public key directory ----------------------

    e2ee = e2eemod.install(socketio, cfg, db, allow, SimpleNamespace(
        current_login=current_login, presence=presence, uid=uid, now_ms=lambda: now_ms(),
        dm=dm, conversations_of=dm.conversations_of, group_member=grp.member,
        audience=up.parse_audience,
        shared_owner=up.shared_owner,
    ))

    # ---- 1:1 voice calls ---------------------------------------------------

    def name_of(login: str) -> str:
        u = db.get_user(login)
        return display_name(login, u["display_name"] if u else None, u["nickname"] if u else None)

    calls = callsmod.install(socketio, cfg, db, allow, SimpleNamespace(
        current_login=current_login, presence=presence, uid=uid, name_of=name_of,
        dm=dm, notify=push.notify, is_bot=is_bot,
        check_envelope=lambda env, conv, sender, other, **kw: e2ee.check_dm_envelope(env, conv, sender, other, **kw),
    ))

    # ---- expiry sweeper -------------------------------------------------

    wake = threading.Event()

    def wake_sweeper() -> None:
        wake.set()

    def next_sleep() -> float:
        """The regular interval, or sooner when a message (e.g. a short-fuse
        one) expires before then, so it's deleted within seconds of its time."""
        delay = float(cfg.effective_sweep_seconds)
        nxt = db.next_expiry()
        if nxt is not None:
            delay = min(delay, max(2.0, (nxt - now_ms()) / 1000 + 1))
        return min(delay, 30.0) if db.has_short_fuse() else delay

    def sweeper():
        last_vacuum = time.monotonic()
        log.info("Sweeper running every %ss; messages live %ss",
                 cfg.effective_sweep_seconds, cfg.message_lifetime_seconds)
        while True:
            try:
                grp.sweep()   # expired group messages (to their own rooms only) and invites
                dm.sweep()   # expired DMs (to their own rooms only) and reports
                up.sweep()   # expired files/stories: unlink on disk, then rows; plus orphans
                push.sweep()  # subscriptions of people no longer on the allowlist
                e2ee.sweep()  # devices of removed people; removed devices once their messages expired; ended daily keys
                if db.dirty and time.monotonic() - last_vacuum >= cfg.vacuum_interval_seconds:
                    db.vacuum()
                    last_vacuum = time.monotonic()
                    log.info("VACUUM complete")
            except Exception:
                log.exception("Sweeper error")
            try:
                delay = next_sleep()
            except Exception:
                delay = cfg.effective_sweep_seconds
            wake.wait(delay)   # threading mode: a real Event; set by wake_sweeper()
            wake.clear()

    db.vacuum()  # start each run from a compact file
    socketio.start_background_task(sweeper)
    app.extensions["tailgate.wake_sweeper"] = wake_sweeper   # lets tests run a sweep now
    app.extensions["tailgate.e2ee"] = e2ee   # lets tests run the key directory sweep
    app.extensions["tailgate.uploads"] = up   # lets tests run the upload sweep
    push.start(socketio)

    return app, socketio
