"""Web push notifications (iOS Home Screen app, plus Android/desktop).

Hard rules, enforced here:

* ZERO CONTENT. A push payload is built only from the constants in
  PAYLOADS plus an expiry timestamp. No message text, file names, story
  details, names, nicknames, logins, conversation ids or counts, ever.
  Nothing passed to notify() is interpolated into a payload.
* Every "should this person be notified?" decision happens HERE, on the
  server. The service worker shows a notification for every push it gets
  (Safari revokes subscriptions that receive silent pushes).
* Sending never blocks chat: notify() only puts a small job on a queue; a
  background worker does the HTTP calls with a short timeout.
* VAPID keys are generated once into the data dir (0600) and reused
  forever. The JWT has a configurable "sub" and an exp well under 12h.
"""

from __future__ import annotations

import base64
import json
import logging
import queue
import threading
import time
from urllib.parse import urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .keys import read_or_create

log = logging.getLogger("tailgate.push")

TTL_SECONDS = 3600            # push services drop undelivered pushes after 1h
JWT_LIFETIME_SECONDS = 6 * 3600   # VAPID exp must be <= 12h ahead (Apple: 403 BadJwtToken)
SEND_TIMEOUT_SECONDS = 5
COLLAPSE_SECONDS = 10         # at most one push per type per person per 10s
TEST_DELAY_SECONDS = 5        # time to close the app before the test arrives
QUEUE_MAX = 500

# The ONLY things a notification can say. Fixed strings, no placeholders.
PAYLOADS = {
    "dm":    {"title": "Orbit", "body": "New DM",                  "tag": "tg-dm",    "url": "/#dms"},
    "chat":  {"title": "Orbit", "body": "New message in a group",  "tag": "tg-chat",  "url": "/#chat"},
    "invite": {"title": "Orbit", "body": "New group invite",       "tag": "tg-invite", "url": "/#chat"},
    "story": {"title": "Orbit", "body": "New story",               "tag": "tg-story", "url": "/#stories"},
    "call":  {"title": "Orbit", "body": "Incoming call",           "tag": "tg-call",  "url": "/#dms"},
    "test":  {"title": "Orbit", "body": "Test notification",       "tag": "tg-test",  "url": "/#chat"},
}
URGENCY = {"dm": "high", "chat": "normal", "invite": "normal", "story": "normal", "call": "high", "test": "high"}
# A call rings for 30 seconds: a push that arrives later is useless, so it dies sooner.
TTL_FOR = {"call": 30}
# Which settings toggle decides each kind: invites ride on "Direct messages
# and group invites"; group messages are also skipped for a muted group (the
# caller leaves those people out).
PREF_FOR = {"dm": "dm", "invite": "dm", "call": "dm", "chat": "chat", "story": "story"}

# Push services real browsers use. Anything else is refused, so a
# subscription can't point the Pi at an arbitrary (e.g. internal) URL.
PUSH_HOST_SUFFIXES = (
    "push.apple.com",                 # Safari / iOS (web.push.apple.com)
    "fcm.googleapis.com",             # Chrome, Edge on Android, ...
    "push.services.mozilla.com",      # Firefox
    "notify.windows.com",             # Edge on Windows
)


LAST_INSTANCE = None


def build_payload(kind: str) -> str:
    """The complete push body. Constants plus a timestamp, nothing else."""
    p = dict(PAYLOADS[kind])
    p["expires_at"] = int(time.time() * 1000) + TTL_FOR.get(kind, TTL_SECONDS) * 1000
    return json.dumps(p, separators=(",", ":"))


def placeholder_subject(subject: str) -> bool:
    """True for contacts Apple won't accept: reserved or local domains."""
    s = subject.lower().rstrip("/>")
    host = s.split("@", 1)[1] if s.startswith("mailto:") and "@" in s else s.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    return (host in ("localhost", "example.com", "example.org", "example.net")
            or host.endswith((".invalid", ".example", ".localhost", ".test", ".local", ".example.com"))
            or host.replace(".", "").isdigit())


def valid_endpoint(endpoint) -> bool:
    if not isinstance(endpoint, str) or len(endpoint) > 2048:
        return False
    try:
        u = urlparse(endpoint)
    except ValueError:
        return False
    host = (u.hostname or "").lower()
    if u.scheme != "https" or not host or u.username or u.password or u.port not in (None, 443):
        return False
    return any(host == s or host.endswith("." + s) for s in PUSH_HOST_SUFFIXES)


def valid_key(value, max_len: int) -> bool:
    if not isinstance(value, str) or not 8 <= len(value) <= max_len:
        return False
    return all(c.isalnum() or c in "-_=" for c in value)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class Push:
    def __init__(self, cfg, db, allow, presence):
        self.cfg, self.db, self.allow, self.presence = cfg, db, allow, presence
        pem = read_or_create(cfg.data_dir / "vapid_private.pem", self._new_key_pem)
        self._private = serialization.load_pem_private_key(pem, password=None)
        self.public_key = _b64url(self._private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))
        self._vapid = None   # py_vapid key, created lazily in the worker
        self._jobs: queue.Queue = queue.Queue(maxsize=QUEUE_MAX)
        self._lock = threading.Lock()
        self._last: dict[tuple[str, str], float] = {}
        self._visible: dict[str, bool] = {}   # sid -> app visible on that device
        self.send_func = None   # tests replace this; default is pywebpush.webpush
        self._hinted = False
        if placeholder_subject(cfg.push_subject):
            log.warning("[push] subject is %r, a placeholder. Apple rejects push tokens without a real "
                        "contact (403 BadJwtToken), so iPhone notifications won't arrive. Set it to your "
                        "own mailto: address in config.toml.", cfg.push_subject)
        global LAST_INSTANCE
        LAST_INSTANCE = self    # lets tests reach the instance and capture payloads

    @staticmethod
    def _new_key_pem() -> bytes:
        key = ec.generate_private_key(ec.SECP256R1())
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())

    # ---- visibility, reported by each socket --------------------------------

    def socket_connected(self, sid: str) -> None:
        with self._lock:
            self._visible[sid] = True   # a socket only exists while the app is open

    def socket_gone(self, sid: str) -> None:
        with self._lock:
            self._visible.pop(sid, None)

    def set_visible(self, sid: str, visible: bool) -> None:
        with self._lock:
            if sid in self._visible:
                self._visible[sid] = bool(visible)

    def _all_visible(self, login: str) -> bool:
        """True only if the person has Tailgate open and EVERY socket says visible."""
        sids = self.presence.sids_for(login)
        with self._lock:
            return bool(sids) and all(self._visible.get(s, False) for s in sids)

    def _any_visible(self, login: str) -> bool:
        sids = self.presence.sids_for(login)
        with self._lock:
            return any(self._visible.get(s, False) for s in sids)

    # ---- deciding who gets a push (all server-side) --------------------------

    def notify(self, kind: str, actor: str, recipients) -> None:
        """Queue a push of `kind` for each recipient that should get one.
        Never the actor, never across a block (either direction), never a
        removed user, never someone who has the app open and visible, and
        at most one per type per person every COLLAPSE_SECONDS."""
        if kind not in PREF_FOR:
            return
        now = time.monotonic()
        for login in recipients:
            if login == actor or not self.allow.is_allowed(login):
                continue
            if not self.db.push_subscriptions_for(login):
                continue
            if not self.db.push_prefs(login)[PREF_FOR[kind]]:
                continue
            a, b = self.db.dm_block_state(login, actor)
            if a or b:
                continue
            # a call rings on screen if ANY of their devices has Orbit open and visible
            if self._any_visible(login) if kind == "call" else self._all_visible(login):
                continue
            with self._lock:
                # calls aren't collapsed (a quick redial must ring); call_start is rate-limited instead
                if kind != "call" and now - self._last.get((login, kind), -1e9) < COLLAPSE_SECONDS:
                    continue
                self._last[(login, kind)] = now
            self._enqueue(login, kind)

    def notify_all(self, kind: str, actor: str) -> None:
        """Stories: everyone with a subscription (prefs decide)."""
        self.notify(kind, actor, self.db.push_logins())

    def send_test(self, login: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if now - self._last.get((login, "test"), -1e9) < COLLAPSE_SECONDS:
                return False
            self._last[(login, "test")] = now
        t = threading.Timer(TEST_DELAY_SECONDS, self._enqueue, (login, "test"))
        t.daemon = True
        t.start()
        return True

    def _enqueue(self, login: str, kind: str) -> bool:
        try:
            self._jobs.put_nowait((login, kind))
            return True
        except queue.Full:
            log.warning("Push queue full; dropping a notification")
            return False

    def forget_user(self, login: str) -> None:
        n = self.db.push_delete_login(login)
        if n:
            log.info("Deleted %d push subscription(s) of a removed user", n)

    def sweep(self) -> None:
        """Delete subscriptions of anyone no longer on the allowlist (e.g.
        removed by editing allowlist.txt while offline)."""
        for login in self.db.push_logins():
            if not self.allow.is_allowed(login):
                self.forget_user(login)
        cutoff = time.monotonic() - 3600
        with self._lock:
            for k in [k for k, v in self._last.items() if v < cutoff]:
                del self._last[k]

    # ---- sending (background worker) ----------------------------------------

    def start(self, socketio) -> None:
        socketio.start_background_task(self._worker)

    def _worker(self) -> None:
        import requests   # pulled in by pywebpush
        session = requests.Session()
        while True:
            login, kind = self._jobs.get()
            try:
                self.deliver(login, kind, session)
            except Exception:
                log.exception("Push worker error")

    def _send(self, sub, payload: str, kind: str, session=None) -> None:
        if self.send_func is not None:
            return self.send_func(sub, payload, kind)
        from py_vapid import Vapid
        from pywebpush import webpush
        if self._vapid is None:
            self._vapid = Vapid.from_pem(self._private.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        webpush(
            sub, data=payload, vapid_private_key=self._vapid,
            # a fresh dict every time: pywebpush caches "aud" into it
            vapid_claims={"sub": self.cfg.push_subject, "exp": int(time.time()) + JWT_LIFETIME_SECONDS},
            ttl=TTL_FOR.get(kind, TTL_SECONDS), headers={"Urgency": URGENCY[kind]},
            timeout=SEND_TIMEOUT_SECONDS, requests_session=session,
        )

    def deliver(self, login: str, kind: str, session=None) -> None:
        if not self.allow.is_allowed(login):
            self.forget_user(login)
            return
        payload = build_payload(kind)
        for row in self.db.push_subscriptions_for(login):
            sub = {"endpoint": row["endpoint"], "keys": {"p256dh": row["p256dh"], "auth": row["auth"]}}
            try:
                self._send(sub, payload, kind, session)
            except Exception as e:   # never log the payload or the endpoint
                status = getattr(getattr(e, "response", None), "status_code", None)
                if status in (404, 410):
                    self.db.push_delete_id(row["id"])
                    log.info("Push subscription gone (%s); deleted it", status)
                elif status == 403:
                    reason = _reason(e)
                    log.warning("Push rejected (403, reason: %s)", reason)
                    if reason == "BadJwtToken" and not self._hinted:
                        self._hinted = True
                        log.warning("BadJwtToken means the push service didn't accept the VAPID token. Check: "
                                    "1) [push] subject in config.toml is your real mailto: address (now %r); "
                                    "2) the Pi's clock is right (timedatectl: 'System clock synchronized: yes'); "
                                    "3) that phone's subscription matches this server's key (tap Turn off "
                                    "notifications, then Enable notifications again).", self.cfg.push_subject)
                elif status is not None:
                    log.warning("Push failed (HTTP %s, reason: %s)", status, _reason(e))
                else:
                    log.warning("Push failed (%s)", type(e).__name__)


def _reason(e) -> str:
    """The push service's short reason code (e.g. Apple's BadJwtToken), if any."""
    try:
        r = e.response.json().get("reason", "")
    except Exception:
        r = ""
    r = "".join(c for c in str(r) if c.isalnum())[:40]
    return r or "unknown"
