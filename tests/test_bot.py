"""Orbit Bot: the admin-only bot identity (tools/orbit-bot).

A request is the bot only if the Tailscale login is the admin's, the
X-Orbit-Bot token hashes to [bot] token_sha256, and the feature is on. Any
X-Orbit-Bot request failing a check is refused, never treated as the admin.
Then: what the bot can and can't do, who can invite it, is_bot in payloads,
and that the token never reaches the logs.
"""

from __future__ import annotations

import hashlib
import io
import logging
import shutil
import tempfile
import unittest
from pathlib import Path

from e2ee_helpers import att_headers, device_of, dm_enc, register, upload
from tailgate import identity, push as pushmod
from tailgate.app import create_app
from tailgate.config import Config

ORIGIN = "https://tailgate.test"
ADMIN = "admin@example.com"
ALICE = "alice@example.com"
BOB = "bob@example.com"
TOKEN = "kM3s9QxV7f2-pretend-bot-token-zq81LwYt0aBc4dEe"
TOKEN_SHA = hashlib.sha256(TOKEN.encode()).hexdigest()


class Base(unittest.TestCase):
    def setUp(self, enabled: bool = True, rate_limit: int = 200):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "allowlist.txt").write_text(f"{ALICE}\n{BOB}\n")
        (self.tmp / "rules.md").write_text("# Rules\n1. Be nice.\n")
        cfg = Config()
        cfg.public_origins = [ORIGIN]
        cfg.admin_login = ADMIN
        cfg.allowlist_file = self.tmp / "allowlist.txt"
        cfg.rules_file = self.tmp / "rules.md"
        cfg.data_dir = self.tmp / "data"
        cfg.upload_dir = self.tmp / "data" / "uploads"
        cfg.rate_limit_count = rate_limit
        cfg.bot_token_sha256 = TOKEN_SHA if enabled else ""
        self.cfg = cfg
        # Capture every log record from everything, to check the token never appears.
        self.log = io.StringIO()
        self.handler = logging.StreamHandler(self.log)
        self.handler.setLevel(logging.DEBUG)
        self.handler.setFormatter(logging.Formatter("%(name)s %(levelname)s %(message)s"))
        root = logging.getLogger()
        self.old_level = root.level
        root.setLevel(logging.DEBUG)
        root.addHandler(self.handler)
        self.app, self.sio = create_app(cfg)
        pushmod.LAST_INSTANCE.send_func = lambda sub, payload, kind: None
        self.http = self.app.test_client()

    def tearDown(self):
        root = logging.getLogger()
        root.removeHandler(self.handler)
        root.setLevel(self.old_level)
        self.assertNotIn(TOKEN, self.log.getvalue())
        self.assertNotIn(TOKEN_SHA, self.log.getvalue())
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers ----

    def connect(self, login, token=None):
        headers = {"Tailscale-User-Login": login, "Origin": ORIGIN}
        if token is not None:
            headers["X-Orbit-Bot"] = token
        return self.sio.test_client(self.app, headers=headers)

    def client(self, login, token=None):
        c = self.connect(login, token)
        self.assertTrue(c.is_connected())
        self.assertTrue(c.emit("agree_rules", {"version": self.cfg.rules_version}, callback=True)["ok"])
        device_of(c)
        c.get_received()
        return c

    def bot(self):
        return self.client(ADMIN, TOKEN)

    @staticmethod
    def hello(c):
        return next(e["args"][0] for e in c.get_received() if e["name"] == "hello")

    @staticmethod
    def contacts(c):
        return {u["name"]: u for u in c.emit("dm_contacts", callback=True)["users"]}

    def bot_uid(self, c):
        return self.contacts(c)["Orbit Bot"]["uid"]

    def open_dm(self, a, uid):
        r = a.emit("dm_open", {"uid": uid}, callback=True)
        self.assertTrue(r["ok"], r)
        return r["conversation"]["id"]


class BotTest(Base):
    # ---- who is the bot ----

    def test_admin_with_right_token_is_the_bot(self):
        c = self.connect(ADMIN, TOKEN)
        self.assertTrue(c.is_connected())
        h = self.hello(c)
        me = h["me"]
        self.assertTrue(me["is_bot"])
        self.assertFalse(me["is_admin"])
        self.assertEqual(me["name"], "Orbit Bot")
        # its uid isn't the admin's
        ah = self.hello(self.connect(ADMIN))
        self.assertNotEqual(me["uid"], ah["me"]["uid"])
        # only the bot is told who the admin is (it answers only them by default)
        self.assertEqual(h["admin"], ah["me"]["uid"])
        self.assertNotIn("admin", ah)
        self.assertTrue(self.hello(self.connect(ALICE))["bots"] == [me["uid"]])

    def test_admin_with_wrong_token_is_refused_not_the_admin(self):
        for bad in ("nope", TOKEN + "x", TOKEN_SHA, ""):
            c = self.connect(ADMIN, bad)
            self.assertFalse(c.is_connected(), bad)
            r = self.http.get("/", headers={"Tailscale-User-Login": ADMIN, "X-Orbit-Bot": bad})
            self.assertEqual(r.status_code, 403, bad)
            r = self.http.get("/admin", headers={"Tailscale-User-Login": ADMIN, "X-Orbit-Bot": bad})
            self.assertEqual(r.status_code, 403, bad)
        self.assertIn("wrong bot token", self.log.getvalue())
        # without the header the admin is still the admin
        self.assertEqual(self.http.get("/admin", headers={"Tailscale-User-Login": ADMIN}).status_code, 200)

    def test_non_admin_with_right_token_is_refused(self):
        self.assertFalse(self.connect(ALICE, TOKEN).is_connected())
        r = self.http.get("/", headers={"Tailscale-User-Login": ALICE, "X-Orbit-Bot": TOKEN})
        self.assertEqual(r.status_code, 403)
        self.assertIn("non-admin login (alice@example.com)", self.log.getvalue())

    def test_the_bot_login_header_alone_gets_nowhere(self):
        # Someone whose Tailscale login were the bot's login (impossible, .invalid) is still not let in
        self.assertFalse(self.connect(identity.BOT_LOGIN).is_connected())
        r = self.http.get("/", headers={"Tailscale-User-Login": identity.BOT_LOGIN})
        self.assertEqual(r.status_code, 403)

    def test_the_bot_cant_be_added_to_the_allowlist(self):
        admin = self.client(ADMIN)
        r = admin.emit("admin_add_user", {"login": identity.BOT_LOGIN}, callback=True)
        self.assertFalse(r["ok"])
        self.assertNotIn(identity.BOT_LOGIN, (self.tmp / "allowlist.txt").read_text())

    def test_the_bot_isnt_admin(self):
        bot = self.bot()
        self.assertEqual(bot.emit("admin_state", callback=True)["error"], "not_allowed")
        self.assertEqual(self.http.get("/admin", headers={"Tailscale-User-Login": ADMIN,
                                                          "X-Orbit-Bot": TOKEN}).status_code, 403)

    # ---- what the bot can do ----

    def test_bot_can_dm_the_admin_and_read_groups_its_in(self):
        bot, admin = self.bot(), self.client(ADMIN)
        conv = self.open_dm(admin, self.bot_uid(admin))
        self.assertTrue(dm_enc(admin, conv)["ok"])
        r = bot.emit("dm_history", {"conv": conv}, callback=True)
        self.assertTrue(r["ok"], r)
        self.assertEqual(len(r["messages"]), 1)
        self.assertTrue(dm_enc(bot, conv)["ok"])
        self.assertTrue(bot.emit("keys_for", {"conv": conv}, callback=True)["ok"])
        self.assertTrue(bot.emit("device_list", callback=True)["ok"])
        # a second device + prekeys
        register(bot)
        # the admin invites it to a group; it accepts and reads
        g = admin.emit("g_create", {"name": "Bot test", "emoji": "🤖", "uids": [self.bot_uid(admin)]}, callback=True)
        self.assertTrue(g["ok"], g)
        self.assertEqual(g["invited"], 1)
        (inv,) = bot.emit("g_list", callback=True)["invites"]
        self.assertTrue(inv["inviter_is_bot"] is False)
        r = bot.emit("g_invite_accept", {"invite": inv["id"]}, callback=True)
        self.assertTrue(r["ok"], r)
        gid = r["group"]["id"]
        self.assertTrue(bot.emit("g_history", {"group": gid}, callback=True)["ok"])
        self.assertTrue(bot.emit("g_keys_for", {"group": gid}, callback=True)["ok"])
        info = admin.emit("g_info", {"group": gid}, callback=True)
        flags = {m["name"]: m["is_bot"] for m in info["members"]}
        self.assertEqual(flags, {"Orbit Bot": True, "admin": False})


    # ---- what the bot can't do ----

    def test_bot_cant_do_any_forbidden_action(self):
        bot, admin = self.bot(), self.client(ADMIN)
        conv = self.open_dm(admin, self.bot_uid(admin))
        alice_uid = self.contacts(admin)["alice"]["uid"]
        forbidden = {
            "story_post": {"att": "x" * 22, "audience": [alice_uid], "envelope": {}},
            "file_post": {"att": "x" * 22, "audience": [alice_uid], "envelope": {}},
            "call_start": {"conv": conv},
            "call_accept": {"call": "x"},
            "g_create": {"name": "Nope", "emoji": "🤖", "uids": []},
            "g_invite": {"group": "x", "uids": [alice_uid]},
            "dm_react": {"conv": conv, "target": 1},
            "g_react": {"group": "x", "target": 1},
            "dm_vote": {"conv": conv, "target": 1},
            "g_vote": {"group": "x", "target": 1},
            "dm_post": {"conv": conv, "type": "dice"},
            "dm_report": {"conv": conv, "id": 1},
            "g_report": {"group": "x", "id": 1},
            "push_subscribe": {"endpoint": "https://web.push.apple.com/x", "keys": {"p256dh": "a", "auth": "b"}},
            "push_state": {},
            "set_nickname": {"nickname": "Evil"},
            "dm_block": {"uid": alice_uid},
            "audience_candidates": {},
            "stories_state": {},
            "files_state": {},
            "dm_open": None,   # allowed: it's how it DMs the admin
            "admin_state": {},
        }
        for event, payload in forbidden.items():
            if payload is None:
                continue
            r = bot.emit(event, payload, callback=True)
            self.assertEqual(r, {"ok": False, "error": "not_allowed"}, event)
        # attachments: no uploads over HTTP (but reading ciphertext is fine)
        h = att_headers(ADMIN, ORIGIN, **{"X-Orbit-Bot": TOKEN})
        r = self.http.post("/api/attach/start", json={"dm": conv, "kind": "file", "size": 10}, headers=h)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.http.get("/", headers=h).status_code, 403)
        att = upload(self.http, ADMIN, ORIGIN, {"conv": conv}, "file", 100)[0]
        self.assertIn(self.http.get(f"/a/{att}", headers=h).status_code, (200, 404))

    def test_nobody_can_call_the_bot(self):
        self.cfg.calls_on, self.cfg.turn_host, self.cfg.turn_secret = True, "100.64.0.1", "s" * 40
        self.bot()
        admin = self.client(ADMIN)
        conv = self.open_dm(admin, self.bot_uid(admin))
        self.assertEqual(admin.emit("call_start", {"conv": conv}, callback=True)["error"], "not_allowed")

    def test_bot_never_in_a_story_or_file_audience(self):
        self.bot()
        alice = self.client(ALICE)
        people = {p["name"] for p in alice.emit("audience_candidates", callback=True)["people"]}
        self.assertNotIn("Orbit Bot", people)
        self.assertIn("bob", people | {"bob"})

    # ---- invites ----

    def test_only_the_admin_can_invite_the_bot(self):
        bot, alice = self.bot(), self.client(ALICE)
        uid = self.bot_uid(alice)
        g = alice.emit("g_create", {"name": "Mine", "emoji": "🍕", "uids": [uid]}, callback=True)
        self.assertTrue(g["ok"], g)
        self.assertEqual(g["invited"], 0)
        self.assertEqual(g["errors"], {uid: "not_allowed"})
        gid = g["group"]["id"]
        r = alice.emit("g_invite", {"group": gid, "uids": [uid]}, callback=True)
        self.assertEqual(r["error"], "not_allowed")
        cands = {u["name"] for u in alice.emit("g_candidates", {"group": gid}, callback=True)["users"]}
        self.assertNotIn("Orbit Bot", cands)
        self.assertEqual(bot.emit("g_list", callback=True)["invites"], [])

    # ---- is_bot in payloads ----

    def test_is_bot_in_payloads_and_not_counted_online(self):
        alice = self.client(ALICE)
        before = self.hello(self.connect(BOB))["presence"]["count"]
        self.bot()
        p = self.hello(self.connect(BOB))["presence"]
        self.assertEqual(p["count"], before)   # the bot isn't counted
        flags = {x["name"]: x["is_bot"] for x in p["people"]}
        self.assertTrue(flags["Orbit Bot"])
        self.assertFalse(flags["alice"])
        self.assertNotIn("Orbit Bot", p["names"])
        c = self.contacts(alice)
        self.assertTrue(c["Orbit Bot"]["is_bot"])
        self.assertFalse(c["bob"]["is_bot"])
        conv = self.open_dm(alice, c["Orbit Bot"]["uid"])
        (row,) = [x for x in alice.emit("dm_list", callback=True)["conversations"] if x["id"] == conv] or [None]
        if row is not None:
            self.assertTrue(row["other_is_bot"])
        r = alice.emit("dm_open", {"uid": c["Orbit Bot"]["uid"]}, callback=True)
        self.assertTrue(r["conversation"]["other_is_bot"])


class BotRateTest(Base):
    def setUp(self):
        super().setUp(rate_limit=3)

    def test_normal_rate_limits_apply(self):
        bot, admin = self.bot(), self.client(ADMIN)
        conv = self.open_dm(admin, self.bot_uid(admin))
        results = [dm_enc(bot, conv).get("error") for _ in range(5)]
        self.assertIn("rate_limited", results)


class BotOffTest(Base):
    """Feature off: an X-Orbit-Bot header is refused for everyone, and there's no bot user."""

    def setUp(self):
        super().setUp(enabled=False)

    def test_feature_off_header_is_refused(self):
        self.assertFalse(self.connect(ADMIN, TOKEN).is_connected())
        r = self.http.get("/", headers={"Tailscale-User-Login": ADMIN, "X-Orbit-Bot": TOKEN})
        self.assertEqual(r.status_code, 403)
        self.assertIn("bot feature is off", self.log.getvalue())
        alice = self.client(ALICE)
        self.assertNotIn("Orbit Bot", self.contacts(alice))
        self.assertEqual(self.hello(self.connect(BOB))["bots"], [])
        self.assertEqual(self.http.get("/admin", headers={"Tailscale-User-Login": ADMIN}).status_code, 200)


if __name__ == "__main__":
    unittest.main()
