"""Tailgate: a private, friends-only group chat behind Tailscale."""

from __future__ import annotations

import logging
import re
import threading
import time
from collections import defaultdict, deque
from types import SimpleNamespace

from flask import Flask, abort, g, render_template, request
from flask_socketio import SocketIO, disconnect, emit

from . import identity
from .allowlist import Allowlist, normalize
from .config import Config
from .db import REPLY_SNIPPET, Database, now_ms
from .rules import Rules
from . import dms, extras, push as pushmod, uploads_api
from .keys import UserIds

log = logging.getLogger("tailgate")

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_EXCESS_NEWLINES = re.compile(r"\n{4,}")
_WS = re.compile(r"\s+")

# Fixed reaction set. Order here is the display order.
REACTIONS = ["\U0001F525", "\U0001F602", "\U0001F62E", "\u2764\ufe0f", "\U0001F44D", "\U0001F44E"]  # fire joy wow heart up down
TYPING_MIN_INTERVAL = 1.0  # seconds; server ignores typing pings faster than this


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
    allow = Allowlist(cfg.allowlist_file, cfg.admin_login)
    presence = Presence()
    limiter = RateLimiter(cfg.rate_limit_count, cfg.rate_limit_window_seconds)
    react_limiter = RateLimiter(30, 10.0)
    report_limiter = RateLimiter(20, 3600.0)
    push_limiter = RateLimiter(10, 60.0)
    typing_last: dict[str, float] = {}
    rules = Rules(cfg.rules_file, fallback_path=cfg.rules_file.parent / "rules.example.md")
    ids = UserIds(cfg.data_dir)
    uid = ids.uid   # logins never leave the server (except to the admin page)
    push = pushmod.Push(cfg, db, allow, presence)

    if not cfg.admin_login:
        log.warning("No admin_login configured; the admin page is disabled.")
    if not cfg.public_origins:
        log.warning(
            "No public_origin configured; falling back to Socket.IO's same-origin check. "
            "Set [server] public_origin to your https://<host>.ts.net:10443 URL."
        )

    socketio = SocketIO(
        app,
        async_mode="threading",
        cors_allowed_origins=cfg.public_origins or None,
        max_http_buffer_size=64 * 1024,
        logger=False,
        engineio_logger=False,
    )

    # ---- helpers --------------------------------------------------------

    def display_name(login: str, name: str | None, nickname: str | None) -> str:
        return nickname or name or login.split("@", 1)[0]

    def reply_payload(row) -> dict | None:
        if row["reply_to"] is None:
            return None
        if row["r_id"] is None or row["r_expires"] <= now_ms():
            return {"id": row["reply_to"], "expired": True}
        body = row["r_body"]
        if len(body) > REPLY_SNIPPET:
            body = body[:REPLY_SNIPPET].rstrip() + "\u2026"
        return {
            "id": row["r_id"],
            "expired": False,
            "author": uid(row["r_author"]),
            "name": display_name(row["r_author"], row["r_display_name"], row["r_nickname"]),
            "body": body,
        }

    def msg_payload(row, reactions: dict | None = None, votes: dict | None = None) -> dict:
        p = {
            "data": extras.loads(row["data"]),   # server-built (extras.py / uploads_api.py)
            "votes": rx_uids(votes),
            "id": row["id"],
            "author": uid(row["author_login"]),
            "name": display_name(row["author_login"], row["display_name"], row["nickname"]),
            "kind": row["kind"],
            "body": row["body"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "reply_to": row["reply_to"],
            "reply": reply_payload(row),
            "reactions": rx_uids(reactions),
        }
        if row["kind"] == "viewonce":
            p["opened"] = [uid(lg) for lg in db.viewonce_opened("main", str(row["id"]))]
        return p

    def rx_uids(reactions: dict | None) -> dict:
        """{emoji: [login, ...]} -> {emoji: [uid, ...]}"""
        return {e: [uid(lg) for lg in logins] for e, logins in (reactions or {}).items()}

    def known_logins() -> set[str]:
        """Everyone currently allowed in. Removed users are never sent to clients."""
        out = set(allow.logins())
        if cfg.admin_login:
            out.add(cfg.admin_login)
        return out

    def login_for_uid(value) -> str | None:
        return ids.login_for(value, known_logins())

    def recent_payloads() -> list[dict]:
        rx = db.reactions_for_room()
        votes = db.votes_for_room()
        return [msg_payload(r, rx.get(r["id"]), votes.get(r["id"])) for r in db.recent_messages(cfg.history_limit)]

    def rules_ok(login: str) -> bool:
        u = db.get_user(login)
        return bool(u) and u["rules_version"] >= cfg.rules_version

    def presence_payload() -> dict:
        people = []
        for login in presence.online_logins():
            u = db.get_user(login)
            if not allow.is_allowed(login):
                continue
            people.append({"uid": uid(login),
                           "name": display_name(login, u["display_name"] if u else "", u["nickname"] if u else None)})
        people.sort(key=lambda p: p["name"].lower())
        # `people` (opaque uid + name) lets the online list start a DM
        return {"count": len(people), "names": [p["name"] for p in people], "people": people}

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
        ident = identity.from_headers(request.headers)
        if ident is None:
            return (
                render_template("gate.html", kind="missing", headers=identity.header_names(request.headers)),
                401,
            )
        if not allow.is_allowed(ident.login):
            return render_template("gate.html", kind="not_invited", login=ident.login), 403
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
            "img-src 'self' data:; "
            "media-src 'self'; "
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

    @app.get("/")
    def index():
        u = db.get_user(g.ident.login)
        needs_rules = not u or u["rules_version"] < cfg.rules_version
        return render_template("index.html", me=g.ident, is_admin=is_admin(g.ident.login),
                               rules=rules.blocks(), needs_rules=needs_rules,
                               require_standalone=cfg.require_standalone)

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
        ident = identity.from_headers(request.headers)
        if ident is None:
            raise ConnectionRefusedError("no_identity")
        if not allow.is_allowed(ident.login):
            raise ConnectionRefusedError("not_invited")
        db.touch_user(ident.login, ident.name)
        presence.add(request.sid, ident.login)
        push.socket_connected(request.sid)
        dm.on_connect(ident.login, request.sid)   # rooms of this user's own conversations
        u = db.get_user(ident.login)
        allowed = known_logins()
        emit("hello", {
            "me": {
                "uid": uid(ident.login),
                "name": display_name(ident.login, u["display_name"], u["nickname"]),
                "tailscale_name": ident.fallback_name,
                "nickname": u["nickname"] or "",
                "is_admin": is_admin(ident.login),
                "rules_ok": u["rules_version"] >= cfg.rules_version,
            },
            "rules_version": cfg.rules_version,
            "reactions": REACTIONS,
            "users": {uid(r["login"]): display_name(r["login"], r["display_name"], r["nickname"])
                      for r in db.all_users() if r["login"] in allowed},
            "seen": {uid(lg): mid for lg, mid in db.all_seen().items() if lg in allowed},
            "server_now": now_ms(),
            "lifetime_ms": cfg.message_lifetime_seconds * 1000,
            "max_length": cfg.max_message_length,
            "max_nickname": cfg.max_nickname_length,
            "messages": recent_payloads(),
            # included here because a socket isn't in the broadcast room
            # until its connect handler returns
            "presence": presence_payload(),
        })
        broadcast_presence()

    @socketio.on("disconnect")
    def on_disconnect(*_args):
        presence.remove(request.sid)
        push.socket_gone(request.sid)
        broadcast_presence()

    @socketio.on("send")
    def on_send(data):
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        body = data.get("body") if isinstance(data, dict) else None
        if not isinstance(body, str):
            return {"ok": False, "error": "bad_request"}
        body = clean_body(body)
        if not body:
            return {"ok": False, "error": "empty"}
        if len(body) > cfg.max_message_length:
            return {"ok": False, "error": "too_long"}
        reply_to = data.get("reply_to")
        if reply_to is not None:
            if isinstance(reply_to, bool) or not isinstance(reply_to, int):
                return {"ok": False, "error": "bad_request"}
        if not rules_ok(login):
            return {"ok": False, "error": "rules"}
        try:
            fuse = extras.fuse_seconds(data.get("fuse"), cfg.message_lifetime_seconds)
        except extras.Invalid as e:
            return {"ok": False, "error": str(e)}
        if not limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        row = db.add_message(login, body, fuse or cfg.message_lifetime_seconds, reply_to=reply_to,
                             data=extras.dumps({"fuse": fuse}) if fuse else None)
        if row is None:
            return {"ok": False, "error": "reply_gone"}
        if fuse:
            wake_sweeper()   # so it's deleted on time, not at the next regular sweep
        socketio.emit("message", msg_payload(row))
        push.notify_all("chat", login)   # queued; prefs, blocks, visibility checked server-side
        typing_last.pop(login, None)
        if db.set_seen(login, row["id"]):  # you've obviously seen your own message
            socketio.emit("seen", {"uid": uid(login), "message_id": row["id"]})
        return {"ok": True, "id": row["id"]}

    def post_message(login: str, kind: str, body: str, data: dict | None, reply_to=None,
                     attachment: dict | None = None):
        """Add a non-text group message (poll, plan, dice, attachment) and
        broadcast it. The caller validated everything and checked the rules
        and rate limit."""
        row = db.add_message(login, body, cfg.message_lifetime_seconds, reply_to=reply_to,
                             kind=kind, data=extras.dumps(data), attachment=attachment)
        if row is None:
            return None
        socketio.emit("message", msg_payload(row))
        push.notify_all("chat", login)   # zero-content, like every push
        if db.set_seen(login, row["id"]):
            socketio.emit("seen", {"uid": uid(login), "message_id": row["id"]})
        return row

    @socketio.on("post")
    def on_post(data):
        """A poll, plan, or dice roll from the "+" menu."""
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        if not isinstance(data, dict):
            return {"ok": False, "error": "bad_request"}
        try:
            kind, body, payload = extras.build(data.get("type"), data)
        except extras.Invalid as e:
            return {"ok": False, "error": str(e)}
        if not rules_ok(login):
            return {"ok": False, "error": "rules"}
        if not limiter.allow(login):   # same budget as text messages
            return {"ok": False, "error": "rate_limited"}
        row = post_message(login, kind, body, payload)
        if row is None:
            return {"ok": False, "error": "not_found"}
        return {"ok": True, "id": row["id"]}

    @socketio.on("vote")
    def on_vote(data):
        """Vote in a poll or answer a plan. One answer per person (or one
        per option for a multiple-choice poll); sending it again changes it."""
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        msg_id = data.get("id") if isinstance(data, dict) else None
        if isinstance(msg_id, bool) or not isinstance(msg_id, int):
            return {"ok": False, "error": "bad_request"}
        if not rules_ok(login):
            return {"ok": False, "error": "rules"}
        if not react_limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        try:
            _row, votes, err = db.vote(msg_id, login, extras.vote_checker(data.get("choice")))
        except extras.Invalid as e:
            return {"ok": False, "error": str(e)}
        if err:
            return {"ok": False, "error": err}
        socketio.emit("votes", {"id": msg_id, "votes": rx_uids(votes)})
        return {"ok": True}

    @socketio.on("poll_close")
    def on_poll_close(data):
        """Only the poll's creator can close it early."""
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        msg_id = data.get("id") if isinstance(data, dict) else None
        if isinstance(msg_id, bool) or not isinstance(msg_id, int):
            return {"ok": False, "error": "bad_request"}
        row = db.get_message(msg_id)
        if row is None:
            return {"ok": False, "error": "not_found"}
        if row["author_login"] != login:
            return {"ok": False, "error": "forbidden"}
        new = extras.closed_poll(row["kind"], row["data"])
        if new is None:
            return {"ok": False, "error": "bad_request"}
        db.set_message_data(msg_id, new)
        socketio.emit("message_data", {"id": msg_id, "data": extras.loads(new)})
        return {"ok": True}

    @socketio.on("viewonce_open")
    def on_viewonce_open(data):
        """A single-use, one-minute token for one look at a view-once photo."""
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        msg_id = data.get("id") if isinstance(data, dict) else None
        if isinstance(msg_id, bool) or not isinstance(msg_id, int):
            return {"ok": False, "error": "bad_request"}
        row = db.get_message(msg_id)
        if row is None or row["kind"] != "viewonce":
            return {"ok": False, "error": "not_found"}
        token, err = up.issue_view_token(login, "main", str(msg_id), row["author_login"])
        if err:
            return {"ok": False, "error": err}
        return {"ok": True, "url": "/v/" + token}

    def viewonce_recipients(scope: str, author: str) -> set[str]:
        if scope == "main":
            return known_logins() - {author}
        conv = db.dm_get_conversation(scope)
        return {conv["user_a"], conv["user_b"]} - {author} if conv else set()

    def viewonce_opened(scope: str, key: str, logins: list[str]) -> None:
        if scope == "main":
            socketio.emit("viewonce_opened", {"id": int(key), "opened": [uid(lg) for lg in logins]})
        else:
            dm.viewonce_opened(scope, key, logins)

    @socketio.on("react")
    def on_react(data):
        login = current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        if not isinstance(data, dict) or data.get("emoji") not in REACTIONS:
            return {"ok": False, "error": "bad_request"}
        msg_id = data.get("id")
        if isinstance(msg_id, bool) or not isinstance(msg_id, int):
            return {"ok": False, "error": "bad_request"}
        if not rules_ok(login):
            return {"ok": False, "error": "rules"}
        if not react_limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        reactions = db.toggle_reaction(msg_id, login, data["emoji"])
        if reactions is None:
            return {"ok": False, "error": "not_found"}
        socketio.emit("reactions", {"id": msg_id, "reactions": rx_uids(reactions)})
        return {"ok": True}

    @socketio.on("typing")
    def on_typing(*_args):
        login = current_login()
        if not login:
            return
        t = time.monotonic()
        if t - typing_last.get(login, 0.0) < TYPING_MIN_INTERVAL:
            return
        typing_last[login] = t
        u = db.get_user(login)
        socketio.emit(
            "typing",
            {"uid": uid(login), "name": display_name(login, u["display_name"], u["nickname"])},
            skip_sid=request.sid,
        )

    @socketio.on("seen")
    def on_seen(data):
        login = current_login()
        if not login:
            return {"ok": False}
        msg_id = data.get("id") if isinstance(data, dict) else None
        if isinstance(msg_id, bool) or not isinstance(msg_id, int):
            return {"ok": False}
        if db.set_seen(login, msg_id):
            socketio.emit("seen", {"uid": uid(login), "message_id": msg_id})
        return {"ok": True}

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
            "messages": recent_payloads(),
            **up.admin_payload(),
            **dm.admin_payload(),   # DM reports only; never conversations
        }

    @socketio.on("admin_delete")
    def on_admin_delete(data):
        if not require_admin():
            return {"ok": False, "error": "forbidden"}
        try:
            msg_id = int(data.get("id"))
        except (AttributeError, TypeError, ValueError, OverflowError):   # OverflowError: Infinity
            return {"ok": False, "error": "bad_request"}
        if not db.delete_message(msg_id):
            return {"ok": False, "error": "not_found"}
        socketio.emit("messages_removed", {"ids": [msg_id], "reason": "deleted"})
        wake_sweeper()   # removes its attachment, if any, from disk now
        return {"ok": True}

    @socketio.on("admin_remove_user")
    def on_admin_remove_user(data):
        if not require_admin():
            return {"ok": False, "error": "forbidden"}
        login = normalize(str(data.get("login", ""))) if isinstance(data, dict) else ""
        if not login or login == cfg.admin_login:
            return {"ok": False, "error": "bad_request"}
        if not allow.remove(login):
            return {"ok": False, "error": "not_found"}
        dm.on_user_removed(login)   # disconnects them and tells their DM partners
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
        display_name=display_name, rules_ok=rules_ok, is_admin=is_admin,
        current_login=current_login, presence=presence, uid=uid, limiter=limiter,
        notify_story=lambda login: push.notify_all("story", login),
        post_message=lambda *a, **k: post_message(*a, **k),
        post_dm=lambda *a, **k: dm.post_attachment(*a, **k),
        dm_reader=lambda login, conv_id: dm.can_read(login, conv_id),
        dm_writer=lambda login, conv_id: dm.can_write(login, conv_id),
        viewonce_recipients=viewonce_recipients,
        viewonce_opened=viewonce_opened,
    ))

    # ---- direct messages --------------------------------------------------

    dm = dms.install(socketio, cfg, db, allow, SimpleNamespace(
        display_name=display_name, rules_ok=rules_ok, is_admin=is_admin,
        current_login=current_login, require_admin=require_admin, presence=presence,
        limiter=limiter, react_limiter=react_limiter, report_limiter=report_limiter,
        clean_body=clean_body, reactions=REACTIONS,
        uid=uid, rx_uids=rx_uids, login_for_uid=login_for_uid, ids=ids,
        notify_dm=lambda actor, other: push.notify("dm", actor, [other]),
        forget_push=push.forget_user,
        wake_sweeper=lambda: wake_sweeper(),
        viewonce_token=up.issue_view_token,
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
                ids = db.delete_expired()
                if ids:
                    log.info("Expired %d message(s)", len(ids))
                    socketio.emit("messages_removed", {"ids": ids, "reason": "expired"})
                dm.sweep()   # expired DMs (to their own rooms only) and reports
                up.sweep()   # expired files/stories: unlink on disk, then rows; plus orphans
                push.sweep()  # subscriptions of people no longer on the allowlist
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
    push.start(socketio)

    return app, socketio
