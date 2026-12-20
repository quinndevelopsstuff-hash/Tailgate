"""1:1 voice calls in DMs (Phase 10). The server is the referee.

Audio goes phone -> coturn (on fivepi's Tailscale IP) -> phone over WebRTC,
relay-only. This module does the signaling over Orbit's Socket.IO
connection and keeps all call state in memory (a call is never stored,
only the log line it leaves in the DM).

Rules, all enforced here:

* call_start: the caller is a participant of that DM (dms.check_participant,
  write mode: the other person is still allowlisted, no block either way,
  rules agreed), calls are configured, neither person is already in a call
  (one call per user, "busy" otherwise), at most CALL_START_PER_MIN a minute.
* Every other event names a call id and is refused ("not_found", the same
  answer as for a call that doesn't exist) unless the sender is one of its
  two participants. call_signal is relayed only between the two sockets
  bound to the call: the caller's, and the ONE callee socket that accepted
  (the callee's other devices stop ringing then). Nothing is broadcast:
  every emit here goes to a participant's socket id.
* Signals are shape-checked and capped at MAX_SIGNAL_BYTES.
* TURN credentials (coturn's REST scheme, 1 hour) are issued only to the
  bound sockets of an ACTIVE call, never in page HTML or the hello payload.
* Ringing ends after RING_TIMEOUT_S ("Missed call"). A bound socket that
  disconnects gets RECONNECT_GRACE_S to come back (call_resume with its
  per-call resume token) before the call ends.
* A block or an allowlist removal ends the call at once (and the ticker
  re-checks both every second).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from collections import deque

from flask import request

log = logging.getLogger("tailgate")

RING_TIMEOUT_S = 30.0
RECONNECT_GRACE_S = 15.0
TURN_TTL_S = 3600
CALL_START_PER_MIN = 5
MAX_SIGNAL_BYTES = 16 * 1024
MAX_CANDIDATE_CHARS = 2048
TICK_S = 1.0
CALL_ID = re.compile(r"^[A-Za-z0-9_-]{16}$")
TOKEN = re.compile(r"^[A-Za-z0-9_-]{22}$")
LAST_INSTANCE = None   # the most recent install(), for tests (like push.LAST_INSTANCE)


def turn_credentials(secret: str, host: str, port: int, now: float | None = None, ttl: int = TURN_TTL_S) -> dict:
    """coturn use-auth-secret ("TURN REST API") credentials: username is
    "<unix expiry>:<opaque id>", password base64(HMAC-SHA1(secret, username)).
    The opaque id is random per issue, so coturn's log can't link calls to
    a person."""
    expiry = int((now if now is not None else time.time()) + ttl)
    username = f"{expiry}:{secrets.token_urlsafe(12)}"
    password = base64.b64encode(hmac.new(secret.encode(), username.encode(), hashlib.sha1).digest()).decode()
    return {
        "urls": [f"turn:{host}:{port}?transport=udp", f"turn:{host}:{port}?transport=tcp"],
        "username": username, "credential": password, "expires_at": expiry * 1000,
    }


def valid_signal(sig) -> bool:
    """offer/answer: {type, sdp}. candidate: {type, candidate: {candidate,
    sdpMid, sdpMLineIndex, usernameFragment} | null}. restart: {type} (the
    callee asks the caller for an ICE-restart offer). Nothing else."""
    if not isinstance(sig, dict):
        return False
    try:
        if len(json.dumps(sig, separators=(",", ":"))) > MAX_SIGNAL_BYTES:
            return False
    except (TypeError, ValueError):
        return False
    t = sig.get("type")
    if t in ("offer", "answer"):
        return set(sig) == {"type", "sdp"} and isinstance(sig["sdp"], str) and 0 < len(sig["sdp"]) <= MAX_SIGNAL_BYTES
    if t == "candidate":
        if set(sig) != {"type", "candidate"}:
            return False
        c = sig["candidate"]
        if c is None:
            return True   # end of candidates
        if not isinstance(c, dict) or not set(c) <= {"candidate", "sdpMid", "sdpMLineIndex", "usernameFragment"}:
            return False
        if not isinstance(c.get("candidate"), str) or len(c["candidate"]) > MAX_CANDIDATE_CHARS:
            return False
        mid, idx, uf = c.get("sdpMid"), c.get("sdpMLineIndex"), c.get("usernameFragment")
        if mid is not None and not (isinstance(mid, str) and len(mid) <= 64):
            return False
        if idx is not None and not (isinstance(idx, int) and not isinstance(idx, bool) and 0 <= idx <= 64):
            return False
        if uf is not None and not (isinstance(uf, str) and len(uf) <= 256):
            return False
        return True
    if t == "restart":
        return set(sig) == {"type"}
    return False


def duration_text(seconds: float) -> str:
    s = max(0, int(seconds))
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return f"{h}:{m:02d}:{sec:02d}" if h else f"{m}:{sec:02d}"


class Call:
    __slots__ = ("id", "conv", "caller", "callee", "state", "started_at", "answered_at",
                 "caller_sid", "callee_sid", "tokens", "ring_deadline", "grace")

    def __init__(self, conv: str, caller: str, callee: str, caller_sid: str):
        self.id = secrets.token_urlsafe(12)
        self.conv, self.caller, self.callee = conv, caller, callee
        self.state = "ringing"           # ringing -> active -> (gone)
        self.started_at = time.time()    # ringing began (wall clock, for the log)
        self.answered_at: float | None = None
        self.caller_sid: str | None = caller_sid
        self.callee_sid: str | None = None   # the ONE callee socket that accepted
        self.tokens = {caller: secrets.token_urlsafe(16), callee: secrets.token_urlsafe(16)}
        self.ring_deadline = time.monotonic() + RING_TIMEOUT_S
        self.grace: dict[str, float] = {}    # login -> monotonic deadline to resume by

    def other(self, login: str) -> str:
        return self.callee if login == self.caller else self.caller

    def sid_of(self, login: str) -> str | None:
        return self.caller_sid if login == self.caller else self.callee_sid


def install(socketio, cfg, db, allow, h):
    """h: current_login, presence, uid, name_of, dm (check_participant,
    system_line), notify (push)."""
    lock = threading.RLock()
    calls: dict[str, Call] = {}
    by_user: dict[str, str] = {}      # login -> call id (one call per user)
    starts: dict[str, deque] = {}     # login -> recent call_start times

    # ---- helpers ------------------------------------------------------------

    def to_sid(sid: str | None, event: str, payload: dict) -> None:
        if sid:
            socketio.emit(event, payload, to=sid)

    def to_user(login: str, event: str, payload: dict, skip: str | None = None) -> None:
        """Every socket of ONE participant (e.g. stop ringing on all devices)."""
        for sid in h.presence.sids_for(login):
            if sid != skip:
                socketio.emit(event, payload, to=sid)

    def rate_ok(login: str) -> bool:
        t = time.monotonic()
        with lock:
            q = starts.setdefault(login, deque())
            while q and t - q[0] > 60:
                q.popleft()
            if len(q) >= CALL_START_PER_MIN:
                return False
            q.append(t)
            return True

    def creds() -> dict:
        return turn_credentials(cfg.turn_secret, cfg.turn_host, cfg.turn_port)

    def peer_info(call: Call, login: str) -> dict:
        other = call.other(login)
        return {"call": call.id, "conv": call.conv, "uid": h.uid(other), "name": h.name_of(other)}

    def find(data, login: str):
        """The call named in data, only if login is one of its participants.
        A foreign id gets the same answer as a missing one."""
        cid = data.get("call") if isinstance(data, dict) else None
        if not isinstance(cid, str) or not CALL_ID.fullmatch(cid):
            return None
        with lock:
            call = calls.get(cid)
            if call is None or login not in (call.caller, call.callee):
                return None
            return call

    def end(call: Call, reason: str) -> None:
        """reason: missed | cancelled | declined | ended | busy_elsewhere |
        failed | blocked | removed. Tells both participants (all their
        sockets), then writes the DM log line."""
        with lock:
            if calls.get(call.id) is not call:
                return   # already ended
            del calls[call.id]
            for lg in (call.caller, call.callee):
                if by_user.get(lg) == call.id:
                    del by_user[lg]
            was_active = call.state == "active"
            call.state = "ended"
        payload = {"call": call.id, "reason": reason}
        to_user(call.caller, "call_ended", payload)
        to_user(call.callee, "call_ended", payload)
        if was_active:
            text, read_by, data = "Voice call \u00b7 " + duration_text(time.time() - (call.answered_at or time.time())), (call.callee,), None
        elif reason == "declined":
            text, read_by, data = "Declined", (call.callee,), None
        else:
            text, read_by, data = "Missed call", (), {"call": "missed"}
        try:
            h.dm.system_line(call.conv, call.caller, text, read_by=read_by, data=data)
        except Exception:
            log.exception("Couldn't write a call log line")

    # ---- events -------------------------------------------------------------

    @socketio.on("call_start")
    def on_call_start(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        if not cfg.calls_on:
            return {"ok": False, "error": "calls_disabled"}   # the [calls] enabled switch
        if not cfg.calls_enabled:
            return {"ok": False, "error": "calls_off"}
        conv_id = data.get("conv") if isinstance(data, dict) else None
        login, conv, other, err = h.dm.check_participant(login, conv_id, write=True)
        if err:
            return {"ok": False, "error": err}
        if h.is_bot(other):
            return {"ok": False, "error": "not_allowed"}   # Orbit Bot can't take calls
        if not rate_ok(login):
            return {"ok": False, "error": "rate_limited"}
        with lock:
            if login in by_user:
                return {"ok": False, "error": "already_in_call"}
            if other in by_user:
                return {"ok": False, "error": "busy"}
            call = Call(conv["id"], login, other, request.sid)
            calls[call.id] = call
            by_user[login] = by_user[other] = call.id
        to_user(other, "call_ringing", peer_info(call, other))
        h.notify("call", login, [other])   # "Orbit / Incoming call", nothing else
        log.info("Call ringing")
        return {"ok": True, **peer_info(call, login), "token": call.tokens[login]}

    @socketio.on("call_accept")
    def on_call_accept(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        if not cfg.calls_on:
            return {"ok": False, "error": "calls_disabled"}
        call = find(data, login)
        if call is None or login != call.callee:
            return {"ok": False, "error": "not_found"}
        if blocked_or_removed(call):
            end(call, "blocked")
            return {"ok": False, "error": "not_found"}
        with lock:
            if call.state != "ringing" or calls.get(call.id) is not call:
                return {"ok": False, "error": "not_ringing"}
            call.state = "active"
            call.answered_at = time.time()
            call.callee_sid = request.sid
        # the callee's other devices stop ringing; the caller starts the offer
        to_user(login, "call_ended", {"call": call.id, "reason": "answered_elsewhere"}, skip=request.sid)
        to_sid(call.caller_sid, "call_accepted", {"call": call.id, "turn": creds()})
        return {"ok": True, **peer_info(call, login), "token": call.tokens[login], "turn": creds()}

    @socketio.on("call_decline")
    def on_call_decline(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        call = find(data, login)
        if call is None or login != call.callee:
            return {"ok": False, "error": "not_found"}
        if call.state != "ringing":
            return {"ok": False, "error": "not_ringing"}
        end(call, "declined")
        return {"ok": True}

    @socketio.on("call_cancel")
    def on_call_cancel(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        call = find(data, login)
        if call is None or login != call.caller:
            return {"ok": False, "error": "not_found"}
        if call.state != "ringing":
            return {"ok": False, "error": "not_ringing"}
        end(call, "cancelled")
        return {"ok": True}

    @socketio.on("call_hangup")
    def on_call_hangup(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        call = find(data, login)
        if call is None:
            return {"ok": False, "error": "not_found"}
        if call.state == "active" and request.sid != call.sid_of(login):
            return {"ok": False, "error": "not_found"}   # only the device in the call
        reason = "failed" if isinstance(data, dict) and data.get("failed") is True else "ended"
        if call.state == "ringing":
            reason = "cancelled" if login == call.caller else "declined"
        end(call, reason)
        return {"ok": True}

    @socketio.on("call_signal")
    def on_call_signal(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        call = find(data, login)
        if call is None or call.state != "active" or request.sid != call.sid_of(login):
            return {"ok": False, "error": "not_found"}
        sig = data.get("signal")
        if not valid_signal(sig):
            return {"ok": False, "error": "bad_signal"}
        if sig["type"] == "offer" and login != call.caller:
            return {"ok": False, "error": "bad_signal"}   # the caller is always the offerer
        if sig["type"] == "answer" and login != call.callee:
            return {"ok": False, "error": "bad_signal"}
        to_sid(call.sid_of(call.other(login)), "call_signal", {"call": call.id, "signal": sig})
        return {"ok": True}

    @socketio.on("call_turn")
    def on_call_turn(data):
        """Fresh TURN credentials, for the bound sockets of an active call only."""
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        if not cfg.calls_on:
            return {"ok": False, "error": "calls_disabled"}
        call = find(data, login)
        if call is None or call.state != "active" or request.sid != call.sid_of(login):
            return {"ok": False, "error": "not_found"}
        return {"ok": True, "turn": creds()}

    @socketio.on("call_resume")
    def on_call_resume(data):
        """A participant's socket came back (iPhone suspended it, the network
        changed): rebind it with the per-call token the old socket got."""
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        if not cfg.calls_on:
            return {"ok": False, "error": "calls_disabled"}
        call = find(data, login)
        tok = data.get("token") if isinstance(data, dict) else None
        if call is None or not isinstance(tok, str) or not TOKEN.fullmatch(tok) \
                or not hmac.compare_digest(tok, call.tokens[login]):
            return {"ok": False, "error": "not_found"}
        if login == call.callee and call.state == "ringing":
            return {"ok": False, "error": "not_found"}   # a ringing callee just gets call_ringing again
        with lock:
            if calls.get(call.id) is not call:
                return {"ok": False, "error": "not_found"}
            old = call.sid_of(login)
            if login == call.caller:
                call.caller_sid = request.sid
            else:
                call.callee_sid = request.sid
            call.grace.pop(login, None)
        if old and old != request.sid:
            to_sid(old, "call_ended", {"call": call.id, "reason": "moved"})
        out = {"ok": True, **peer_info(call, login), "state": call.state, "role": "caller" if login == call.caller else "callee",
               "answered_at": int(call.answered_at * 1000) if call.answered_at else None}
        if call.state == "active":
            out["turn"] = creds()
            to_sid(call.sid_of(call.other(login)), "call_peer_back", {"call": call.id})
        return out

    # ---- lifecycle hooks (called from app.py / dms.py) ------------------------

    def on_connect(login: str, sid: str) -> None:
        """A ringing callee's new socket rings too (e.g. they tapped the push)."""
        with lock:
            cid = by_user.get(login)
            call = calls.get(cid) if cid else None
        if call is not None and call.state == "ringing" and login == call.callee:
            to_sid(sid, "call_ringing", peer_info(call, login))

    def on_disconnect(login: str | None, sid: str) -> None:
        if not login:
            return
        with lock:
            cid = by_user.get(login)
            call = calls.get(cid) if cid else None
            if call is None or call.sid_of(login) != sid:
                return
            call.grace[login] = time.monotonic() + RECONNECT_GRACE_S
        to_sid(call.sid_of(call.other(login)), "call_peer_away", {"call": call.id})

    def end_for_user(login: str, reason: str) -> None:
        with lock:
            cid = by_user.get(login)
            call = calls.get(cid) if cid else None
        if call is not None:
            end(call, reason)

    def on_block(a: str, b: str) -> None:
        with lock:
            cid = by_user.get(a)
            call = calls.get(cid) if cid else None
        if call is not None and b in (call.caller, call.callee):
            end(call, "blocked")

    def blocked_or_removed(call: Call) -> bool:
        if not allow.is_allowed(call.caller) or not allow.is_allowed(call.callee):
            return True
        a, b = db.dm_block_state(call.caller, call.callee)
        return a or b

    def tick() -> None:
        t = time.monotonic()
        with lock:
            snapshot = list(calls.values())
        for call in snapshot:
            if blocked_or_removed(call):
                end(call, "blocked")
            elif call.state == "ringing" and t >= call.ring_deadline:
                end(call, "missed")
            elif any(t >= d for d in call.grace.values()):
                end(call, "ended" if call.state == "active" else "missed")
        with lock:
            for lg in [lg for lg, q in starts.items() if not q or t - q[-1] > 60]:
                del starts[lg]

    def ticker() -> None:
        while True:
            socketio.sleep(TICK_S)
            try:
                tick()
            except Exception:
                log.exception("Call ticker error")

    def snapshot() -> dict:
        with lock:
            return {"calls": dict(calls), "by_user": dict(by_user)}

    socketio.start_background_task(ticker)

    global LAST_INSTANCE
    LAST_INSTANCE = type("Calls", (), {
        "on_connect": staticmethod(on_connect), "on_disconnect": staticmethod(on_disconnect),
        "end_for_user": staticmethod(end_for_user), "on_block": staticmethod(on_block),
        "tick": staticmethod(tick), "snapshot": staticmethod(snapshot),
    })()
    return LAST_INSTANCE
