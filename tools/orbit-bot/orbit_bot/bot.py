"""Orbit Bot: a real end-to-end encrypted test user.

It joins Orbit as its own user ("Orbit Bot", login orbit-bot@bot.invalid on
the server), with its own device keys and daily keys, and answers each
message it receives with a short diagnostic report, encrypted like any
other message. It sees only the chats it's in, like any user.

Nothing secret is logged: no message text, no keys, no token. Decrypted
message text is never written to disk; attachments are decrypted chunk by
chunk into a temp file in a 0700 dir, checked, and deleted at once.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import queue
import signal
import stat
import sys
import tempfile
import threading
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path

import requests
import socketio

from . import crypto as C, media, store

log = logging.getLogger("orbit-bot")

VERSION = "1.0"
MB = 1024 * 1024
HELP = ("Orbit Bot answers every message with what it saw: whether it decrypted, the signature, the sending device, "
        "how many devices it was encrypted to, the daily key, sizes and delay. Photos, videos and files are "
        "decrypted and checked for leftover location or device metadata.\n"
        "!ping · is it alive, clock offset, round trip\n"
        "!keys · its devices, daily key windows, last sweep\n"
        "!echo <text> · sends the text back, encrypted\n"
        "!quiet / !loud · stop / start reports in this chat (commands still work)\n"
        "!help · this")


@dataclass
class Settings:
    server: str
    token_file: Path
    state_dir: Path
    allow_dms_from: str = "admin"      # "admin" | "everyone"
    max_attachment_bytes: int = 300 * MB


def load_settings(path: Path) -> Settings:
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    server = str(raw.get("server", "")).strip().rstrip("/")
    if not server.startswith("https://") and not server.startswith("http://127.0.0.1"):
        raise SystemExit("[orbit-bot] server must be the https:// URL friends open (tailscale serve status)")
    allow = str(raw.get("allow_dms_from", "admin")).strip()
    if allow not in ("admin", "everyone"):
        raise SystemExit('[orbit-bot] allow_dms_from must be "admin" or "everyone"')
    mx = int(float(raw.get("max_attachment_mb", 300)) * MB)
    return Settings(server, Path(raw.get("token_file", "")).expanduser(),
                    Path(raw.get("state_dir", "")).expanduser(), allow, max(1, min(mx, 300 * MB)))


def read_token(path: Path) -> str:
    st = path.stat()
    if st.st_mode & 0o077:
        raise SystemExit(f"[orbit-bot] {path} must be readable by its owner only: chmod 600 {path}")
    token = path.read_text().strip()
    if len(token) < 32:
        raise SystemExit("[orbit-bot] the token is too short; make one with secrets.token_urlsafe(32)")
    return token


def short_hex(b64id: str, n: int = 3) -> str:
    try:
        return C.b64d(b64id).hex()[: 2 * n]
    except C.CryptoError:
        return "?"


def human_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < MB:
        return f"{n / 1024:.1f} KB"
    if n < 1024 * MB:
        return f"{n / MB:.1f} MB"
    return f"{n / (1024 * MB):.2f} GB"


def human_ms(ms: int) -> str:
    s = round(ms / 1000)
    return f"{s // 60}:{s % 60:02d}"


def utc(ms: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ms / 1000))


class JsonState:
    """Small non-secret state (key fingerprints, quiet chats) as JSON, 0600."""

    def __init__(self, path: Path):
        self.path = path
        try:
            self.data = json.loads(path.read_text())
        except (OSError, ValueError):
            self.data = {}

    def save(self) -> None:
        store.write_private(self.path, C.jdump(self.data))


class Bot:
    def __init__(self, s: Settings):
        self.s = s
        self.token = read_token(s.token_file)
        self.state_dir = store.ensure_dir(s.state_dir)
        self.tmp_dir = store.ensure_dir(s.state_dir / "tmp")
        for p in self.tmp_dir.iterdir():   # leftovers from a crash
            p.unlink(missing_ok=True)
        self.devices = store.DeviceStore(self.state_dir)
        self.prekeys = store.PrekeyStore(self.state_dir)
        self.keywatch = JsonState(self.state_dir / "keywatch.json")
        self.chats = JsonState(self.state_dir / "chats.json")
        self.dev: C.Device | None = None
        self.me = self.admin = None
        self.names: dict[str, str] = {}
        self.offset = 0
        self.lifetime_ms = None
        self.max_length = 2000
        self.ready = threading.Event()
        self.started = time.time()
        self.last_sweep: tuple[int, int] | None = None   # (server ms, keys deleted)
        self.seen: dict[str, dict] = {}                   # chat -> {client_id: message id}
        self.keys: dict[str, dict] = {}                   # chat -> keys_for answer
        self.work: queue.Queue = queue.Queue()
        self.stop = threading.Event()
        self.http = requests.Session()
        self.http.headers.update({"X-Orbit-Bot": self.token, "User-Agent": "orbit-bot/" + VERSION})
        self.sio = socketio.Client(reconnection=True, reconnection_delay=2, reconnection_delay_max=60,
                                   logger=False, engineio_logger=False)
        self._wire()

    # ---------- time ----------
    def server_now(self) -> int:
        return int(time.time() * 1000) + self.offset

    def note_server_time(self, t) -> None:
        if C.is_int(t):
            self.offset = t - int(time.time() * 1000)

    # ---------- socket ----------
    def call(self, event: str, data=None, timeout: float = 15):
        try:
            res = self.sio.call(event, data if data is not None else {}, timeout=timeout)
        except (socketio.exceptions.TimeoutError, socketio.exceptions.BadNamespaceError):
            return {"ok": False, "error": "timeout"}
        return res if isinstance(res, dict) else {"ok": False, "error": "bad_answer"}

    def _wire(self) -> None:
        sio = self.sio
        sio.on("connect", lambda: log.info("Connected to %s", self.s.server))
        sio.on("disconnect", lambda *a: (self.ready.clear(), log.warning("Disconnected; reconnecting")))
        sio.on("connect_error", self._on_connect_error)
        sio.on("hello", lambda h: self.work.put(("hello", h)))
        sio.on("dm_message", lambda m: self.work.put(("dm", m)))
        sio.on("g_message", lambda m: self.work.put(("group", m)))
        sio.on("keys_changed", lambda p: self.work.put(("keys_changed", p)))
        sio.on("devices_changed", lambda *a: self.work.put(("devices_changed", None)))
        sio.on("g_invites_changed", lambda *a: self.work.put(("invites", None)))
        sio.on("user_updated", lambda u: self.names.__setitem__(u.get("uid"), u.get("name")) if isinstance(u, dict) else None)
        sio.on("removed", lambda *a: log.error("The server says the bot was removed"))

    def _on_connect_error(self, data=None):
        msg = data.get("message") if isinstance(data, dict) else data
        if msg == "forbidden":
            log.error("The server refused the bot: check [bot] token_sha256 on the server matches this token, "
                      "and that this device's Tailscale login is the admin's")
        else:
            log.warning("Couldn't connect (%s); retrying", msg)

    def run(self) -> None:
        signal.signal(signal.SIGTERM, lambda *_a: self.stop.set())
        signal.signal(signal.SIGINT, lambda *_a: self.stop.set())
        threading.Thread(target=self._worker, name="work", daemon=True).start()
        threading.Thread(target=self._hourly, name="hourly", daemon=True).start()
        delay = 2
        while not self.stop.is_set():
            try:
                # (websocket-client sends Origin itself: scheme://host:port of
                # the server URL, which is the public origin the server allows)
                self.sio.connect(self.s.server, headers={"X-Orbit-Bot": self.token,
                                                         "User-Agent": "orbit-bot/" + VERSION},
                                 transports=["websocket"], wait_timeout=20)
                break
            except socketio.exceptions.ConnectionError as e:
                log.warning("Couldn't connect (%s); retrying in %ss", e, delay)
                self.stop.wait(delay)
                delay = min(delay * 2, 120)
        self.stop.wait()
        log.info("Stopping")
        try:
            self.sio.disconnect()
        except Exception:
            pass

    # ---------- one worker thread: everything happens here, in order ----------
    def _worker(self) -> None:
        while True:
            kind, payload = self.work.get()
            try:
                if kind == "hello":
                    self.on_hello(payload)
                elif not self.ready.is_set():
                    continue
                elif kind == "dm":
                    self.on_message("dm", payload)
                elif kind == "group":
                    self.on_message("group", payload)
                elif kind == "keys_changed":
                    chat = payload.get("conv") or payload.get("group") if isinstance(payload, dict) else None
                    self.keys.pop(chat, None)
                elif kind == "devices_changed":
                    self.check_own_devices()
                elif kind == "invites":
                    self.handle_invites()
                elif kind == "hourly":
                    self.refresh_prekeys()
            except Exception:
                log.exception("Error while handling %s (no message content is logged)", kind)

    def _hourly(self) -> None:
        while not self.stop.wait(3600):
            self.work.put(("hourly", None))

    # ---------- setup on every (re)connect ----------
    def on_hello(self, h: dict) -> None:
        self.ready.clear()
        # hello is sent from inside the server's connect handler: wait until
        # this client has finished connecting before calling anything
        for _ in range(100):
            if "/" in self.sio.namespaces:
                break
            time.sleep(0.1)
        self.note_server_time(h.get("server_now"))
        self.me = h["me"]["uid"]
        self.admin = h.get("admin")
        if not h["me"].get("is_bot") or not self.admin:
            log.error("Connected, but not as the bot (is [bot] on in the server's config.toml?); stopping")
            self.stop.set()
            return
        self.lifetime_ms = h.get("lifetime_ms")
        self.max_length = h.get("max_length") or 2000
        self.names = dict(h.get("users") or {})
        if not h["me"].get("rules_ok"):
            r = self.call("agree_rules", {"version": h.get("rules_version")})
            log.info("Agreed to the house rules: %s", "ok" if r.get("ok") else r.get("error"))
        ok = self.setup_device()
        if ok is None:   # a timeout: try the whole setup again shortly
            threading.Timer(10, lambda: self.work.put(("hello", h))).start()
            return
        if not ok:
            self.stop.set()
            return
        self.refresh_prekeys()
        self.check_own_devices()
        self.keys.clear()
        self.ready.set()
        self.handle_invites()
        log.info("Ready as %s (device %s)", h["me"].get("name"), short_hex(self.dev.device_id))

    def setup_device(self) -> bool | None:
        if self.dev is None:
            if self.devices.exists():
                try:
                    self.dev = self.devices.load()
                except Exception as e:
                    log.error("The saved device in %s can't be used (%s). Not replacing it on my own: "
                              "remove the state dir to start over as a new device.", self.state_dir, e)
                    return False
            else:
                self.dev = self.devices.create(self.server_now())
                log.info("Created a new device %s", short_hex(self.dev.device_id))
        r = self.call("device_register", self.dev.bundle)
        if r.get("error") == "timeout":
            log.warning("Registering the device timed out; retrying")
            return None
        if not r.get("ok"):
            if r.get("error") == "device_removed":
                log.error("This device was removed from the bot's account. Not replacing it on my own: "
                          "remove the state dir to start over as a new device.")
            else:
                log.error("Couldn't register the device: %s", r.get("error"))
            return False
        self.note_server_time(r.get("server_time"))
        return True

    def refresh_prekeys(self) -> None:
        """Sweep, then top up a week of daily keys, by the SERVER's clock and
        with the SERVER's message lifetime (prekeystore.js)."""
        t = self.call("prekeys_upload", {"prekeys": []})
        if not t.get("ok"):
            log.warning("Couldn't get the server's time for daily keys: %s", t.get("error"))
            return
        now = t["server_time"]
        self.note_server_time(now)
        gone = self.prekeys.sweep(now, self.lifetime_ms)
        self.last_sweep = (now, len(gone))
        if gone:
            log.info("Deleted %d expired daily key(s)", len(gone))
        r = self.prekeys.top_up(self.dev, now)
        if r["upload"]:
            res = self.call("prekeys_upload", {"prekeys": r["upload"]})
            if res.get("ok"):
                self.note_server_time(res.get("server_time"))
            else:
                log.error("Uploading daily keys failed: %s", res.get("error"))
        if r["failed"]:
            log.error("Couldn't save a daily key; the bot can't receive new messages until that works")
        elif r["made"]:
            log.info("Made %d daily key(s)", r["made"])

    def check_own_devices(self) -> None:
        r = self.call("device_list")
        if not r.get("ok"):
            return
        ids = sorted(d["device_id"] for d in r["devices"])
        prev = self.keywatch.data.get("account")
        self.keywatch.data["account"] = ids
        self.keywatch.save()
        if self.dev.device_id not in ids:
            log.error("This device is no longer on the bot's account")
        if isinstance(prev, list):
            new = [i for i in ids if i not in prev and i != self.dev.device_id]
            for i in new:
                log.warning("A device this bot has never seen was added to its account: %s", short_hex(i))

    def handle_invites(self) -> None:
        r = self.call("g_list")
        if not r.get("ok"):
            return
        for inv in r.get("invites", []):
            if inv.get("inviter") == self.admin:
                a = self.call("g_invite_accept", {"invite": inv["id"]})
                log.info("Accepted a group invite from the admin: %s", "ok" if a.get("ok") else a.get("error"))
            else:
                self.call("g_invite_decline", {"invite": inv["id"]})
                log.info("Declined a group invite that wasn't from the admin")

    # ---------- keys ----------
    def keys_for(self, scope: str, chat: str, fresh: bool = False) -> dict | None:
        if not fresh and chat in self.keys:
            return self.keys[chat]
        r = self.call("keys_for", {"conv": chat}) if scope == "dm" else self.call("g_keys_for", {"group": chat})
        if not r.get("ok"):
            return None
        self.note_server_time(r.get("server_time"))
        # the directory's own signatures: a bundle that doesn't verify is dropped,
        # a daily key that doesn't verify is treated as missing
        devs = []
        for b in r["devices"]:
            if not C.verify_bundle(b):
                continue
            if b.get("prekey") and not C.verify_prekey(b["prekey"], b["device_id"], b["ed25519_pub"]):
                b = dict(b, prekey=None)
            devs.append(b)
        r["devices"] = devs
        self.keys[chat] = r
        self.watch_keys(r)
        return r

    def watch_keys(self, keys: dict) -> None:
        """keywatch.js: a stored fingerprint per person. A change is logged
        with the new safety code (to the local log only, never to a chat)."""
        by_uid: dict[str, list] = {}
        for b in keys["devices"]:
            by_uid.setdefault(b["uid"], []).append(b)
        fps = self.keywatch.data.setdefault("people", {})
        changed = False
        mine = [b for b in by_uid.get(self.me, []) if not b.get("removed")]
        for uid, lst in by_uid.items():
            fp = C.fingerprint(lst)
            if not fp:
                continue
            prev = fps.get(uid)
            if prev == fp:
                continue
            fps[uid] = fp
            changed = True
            if uid == self.me:
                continue
            name = self.names.get(uid, "someone")
            theirs = [b["ed25519_pub"] for b in lst if not b.get("removed")]
            code = " ".join(C.safety_code([b["ed25519_pub"] for b in mine] + theirs))
            if prev is None:
                log.info("Safety code with %s: %s", name, code)
            else:
                log.warning("%s's security code changed. New safety code: %s", name, code)
                self.keywatch.data.setdefault("pending", {})[uid] = True
        if changed:
            self.keywatch.save()

    def take_key_change(self, uid: str) -> bool:
        p = self.keywatch.data.get("pending", {})
        if p.pop(uid, None):
            self.keywatch.save()
            return True
        return False

    # ---------- receiving ----------
    def on_message(self, scope: str, m: dict) -> None:
        chat = m.get("conv") if scope == "dm" else m.get("group")
        author = m.get("author")
        if not isinstance(chat, str) or author == self.me:
            return
        if isinstance(m.get("name"), str):
            self.names[author] = m["name"]
        if scope == "dm" and self.s.allow_dms_from == "admin" and author != self.admin:
            return   # silently
        arrived = self.server_now()
        if m.get("kind") != "enc":
            log.info("A %s message arrived unencrypted (kind %s)", scope, m.get("kind"))
            if not self.quiet(chat):
                self.send(scope, chat, f"⚠ this message wasn't end-to-end encrypted (kind {m.get('kind')})",
                          reply_to=m.get("id"))
            return
        meta = m.get("data") or {}
        expect = {"scope": scope, ("conv" if scope == "dm" else "group"): chat, "kind": meta.get("type") or "text",
                  "limits": {"text": self.max_length}}
        seen = self.seen.setdefault(chat, {})
        r = None
        for attempt in range(2):
            keys = self.keys_for(scope, chat, fresh=attempt > 0)
            if keys is None:
                break
            sender = {b["device_id"]: b["ed25519_pub"] for b in keys["devices"] if b["uid"] == author}
            r = C.open_envelope(m.get("envelope"), expect, self.dev.device_id, self.prekeys.open, sender, seen, m.get("id"))
            if r.ok or r.reason not in ("unknown_sender", "bad_signature"):
                break
        name = self.names.get(author, "someone")
        if r is None or not r.ok:
            reason = r.reason if r else "no_keys"
            log.warning("A %s message from %s didn't decrypt: %s", scope, name, reason)
            if not self.quiet(chat):
                self.send(scope, chat, "✗ couldn't decrypt: " + reason + {
                    "bad_signature": " (the signature doesn't match the sender's device)",
                    "unknown_sender": " (signed by a device that isn't the author's)",
                    "prekey_deleted": " (its daily key was already deleted)",
                    "not_for_this_device": " (not encrypted to this bot's device)",
                    "duplicate": " (a replayed message)",
                    "wrong_conversation": " (written for another chat)",
                }.get(reason, ""), reply_to=m.get("id"))
            return
        p = r.plain
        log.info("Decrypted a %s %s from %s (%d B envelope)", scope, p["kind"], name, len(C.jdump(m["envelope"])))
        if p["kind"] == "text" and p["body"].startswith("!"):
            self.command(scope, chat, author, p["body"], m.get("id"))
            return
        if self.quiet(chat):
            return
        report = self.report(m, r, arrived)
        if self.take_key_change(author):
            report += f"\n⚠ {name}'s security code changed since the bot last saw them (new code in the bot's log)"
        if p["kind"] == "attachment":
            report += "\n" + self.check_attachment(p)
        self.send(scope, chat, report, reply_to=m.get("id"))

    def report(self, m: dict, r: C.Opened, arrived: int) -> str:
        p, env = r.plain, m["envelope"]
        size = len(C.jdump(env))
        n = len(env["recipients"])
        if p["kind"] == "text":
            what = f"{human_bytes(len(p['body'].encode('utf-8')))} text"
        elif p["kind"] == "attachment":
            what = f"{p['type']} attachment"
        else:
            what = p["kind"]
        delay = max(0.0, (arrived - int(r.aad["ts"])) / 1000)   # (clamped: the sender's clock may run ahead)
        return (f"✓ decrypted · signature OK · from device {short_hex(r.aad['sender_device'])} · "
                f"encrypted to {n} device{'s' if n != 1 else ''} · daily key {short_hex(r.prekey_id, 2)}… · "
                f"{human_bytes(size)} envelope / {what} · arrived {delay:.1f} s after sending")

    def check_attachment(self, p: dict) -> str:
        label = "view-once photo" if p["type"] == "viewonce" else p["type"]
        if p["type"] == "viewonce":
            return f"📎 {label}, {human_bytes(p['size'])}: not opened (opening it would use up the view)"
        if p["size"] > self.s.max_attachment_bytes:
            return (f"📎 {label}, {human_bytes(p['size'])}: bigger than the bot's "
                    f"{human_bytes(self.s.max_attachment_bytes)} limit, so it wasn't downloaded")
        ct_size = C.ciphertext_size(p["size"])
        url = f"{self.s.server}/a/{p['att_id']}"
        fd, tmp = tempfile.mkstemp(dir=self.tmp_dir, prefix="att-")
        os.fchmod(fd, 0o600)
        try:
            with os.fdopen(fd, "wb") as out:
                def get_chunk(i: int) -> bytes:
                    a, z = C.ct_range(i, ct_size)
                    resp = self.http.get(url, headers={"Range": f"bytes={a}-{z - 1}"}, timeout=60)
                    if resp.status_code not in (200, 206):
                        raise C.CryptoError(f"download failed (HTTP {resp.status_code})")
                    body = resp.content
                    if resp.status_code == 200:   # the whole file: take this chunk's part
                        body = body[a:z]
                    if len(body) != z - a:
                        raise C.CryptoError("short chunk")
                    return body

                C.decrypt_chunks(p, get_chunk, lambda _i, pt: out.write(pt))
            rep = media.analyze(tmp)
        except C.CryptoError as e:
            log.warning("An attachment didn't decrypt: %s", e)
            return f"📎 {label}: ✗ couldn't decrypt it ({e}): every chunk must verify, the last one marked final"
        except requests.RequestException as e:
            return f"📎 {label}: ✗ couldn't download it ({type(e).__name__})"
        finally:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
        bits = [f"📎 {label} · {rep.type} · {human_bytes(rep.size)}"]
        if rep.width and rep.height:
            bits.append(f"{rep.width}×{rep.height}")
        if rep.duration_ms is not None:
            bits.append(human_ms(rep.duration_ms))
        bits.append(f"sha256 {rep.sha256[:12]}…")
        line = " · ".join(bits)
        notes = []
        if p.get("width") and rep.width and (p["width"], p["height"]) != (rep.width, rep.height):
            notes.append(f"says {p['width']}×{p['height']}")
        if p["type"] in ("photo", "doodle") and rep.type not in ("JPEG", "PNG"):
            notes.append(f"a {p['type']} that isn't an image the app makes")
        if rep.note:
            notes.append(rep.note)
        if notes:
            line += " (" + "; ".join(notes) + ")"
        log.info("Checked an attachment: %s, %s, metadata %s", rep.type, human_bytes(rep.size),
                 "found" if rep.found else "none")
        return line + "\n" + rep.metadata_line()

    # ---------- commands ----------
    def quiet(self, chat: str) -> bool:
        return chat in self.chats.data.get("quiet", [])

    def command(self, scope: str, chat: str, author: str, body: str, msg_id) -> None:
        cmd, _, arg = body.strip().partition(" ")
        cmd = cmd.lower()
        log.info("Command %s in a %s", cmd if cmd in ("!help", "!ping", "!keys", "!echo", "!quiet", "!loud") else "(unknown)", scope)
        if cmd == "!help":
            text = HELP
        elif cmd == "!ping":
            t0 = time.monotonic()
            r = self.call("prekeys_upload", {"prekeys": []})
            rtt = (time.monotonic() - t0) * 1000
            if r.get("ok"):
                self.note_server_time(r["server_time"])
            up = int(time.time() - self.started)
            text = (f"pong · round trip {rtt:.0f} ms · clock offset {self.offset / 1000:+.1f} s · "
                    f"up {up // 3600} h {up % 3600 // 60} m")
        elif cmd == "!keys":
            text = self.keys_text()
        elif cmd == "!echo":
            text = arg.strip() or "(nothing to echo)"
        elif cmd in ("!quiet", "!loud"):
            q = set(self.chats.data.get("quiet", []))
            (q.add if cmd == "!quiet" else q.discard)(chat)
            self.chats.data["quiet"] = sorted(q)
            self.chats.save()
            text = ("Quiet in this chat: no more reports (commands still work). !loud to undo."
                    if cmd == "!quiet" else "Reports are back on in this chat.")
        else:
            text = "Unknown command. !help lists them."
        self.send(scope, chat, text[: self.max_length], reply_to=msg_id)

    def keys_text(self) -> str:
        r = self.call("device_list")
        lines = []
        if r.get("ok"):
            for d in r["devices"]:
                me = " (this one)" if d["device_id"] == self.dev.device_id else ""
                lines.append(f"device {short_hex(d['device_id'])}{me} · since {utc(d['created_at'])}")
        now = self.server_now()
        live = sorted((x for x in self.prekeys.list() if x["notAfter"] > now), key=lambda x: x["notBefore"])
        if live:
            cur = next((x for x in live if x["notBefore"] <= now < x["notAfter"]), None)
            lines.append(f"daily keys: {len(live)} windows, {utc(live[0]['notBefore'])} → {utc(live[-1]['notAfter'])}"
                         + (f" · current {short_hex(cur['prekeyId'], 2)}…" if cur else " · none current!"))
        else:
            lines.append("daily keys: none!")
        old = len(self.prekeys.list()) - len(live)
        if old:
            lines.append(f"{old} expired daily key(s) kept until their messages expire")
        if self.last_sweep:
            lines.append(f"last sweep {utc(self.last_sweep[0])}, deleted {self.last_sweep[1]}")
        return "\n".join(lines)

    # ---------- sending ----------
    def send(self, scope: str, chat: str, text: str, reply_to=None) -> bool:
        text = text.strip()[: self.max_length] or "…"
        plain = {"kind": "text", "body": text,
                 "reply_to": str(reply_to) if reply_to is not None and C.is_int(reply_to) else None}
        where = {"conv": chat} if scope == "dm" else {"group": chat}
        for attempt in range(3):
            keys = self.keys_for(scope, chat, fresh=attempt > 0)
            if keys is None:
                log.warning("Couldn't fetch keys to reply")
                return False
            recips, _stale = C.recipients_v3(keys["devices"], self.server_now())
            if not any(x["device_id"] == self.dev.device_id for x in recips):
                self.refresh_prekeys()
                continue
            env = C.encrypt_v3(scope, where, self.dev, recips, plain, limits={"text": self.max_length},
                               ts=self.server_now())
            res = self.call("dm_send" if scope == "dm" else "g_send", dict(where, envelope=env))
            if res.get("ok"):
                return True
            err = res.get("error")
            if err == "rate_limited":
                time.sleep(3)
                continue
            if err not in ("devices_changed", "prekeys_changed", "unknown_device"):
                log.warning("Reply refused: %s", err)
                return False
        log.warning("Reply not sent after retries")
        return False


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="orbit-bot", description="Orbit Bot: an end-to-end encrypted test user")
    ap.add_argument("--config", required=True, type=Path, help="path to the bot's config.toml")
    ap.add_argument("--debug", action="store_true", help="more logging (still no content or secrets)")
    args = ap.parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=logging.DEBUG if args.debug else logging.INFO,
                        format="%(levelname)s %(message)s")
    for noisy in ("urllib3", "socketio", "engineio", "websocket"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    os.umask(0o077)
    s = load_settings(args.config)
    if s.state_dir.exists() and stat.S_IMODE(s.state_dir.stat().st_mode) & 0o077:
        os.chmod(s.state_dir, 0o700)
    Bot(s).run()
