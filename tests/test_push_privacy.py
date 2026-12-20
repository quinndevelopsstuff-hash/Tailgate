"""Zero-content notifications: a push payload must never carry user content.

Run from the repo root:  .venv/bin/python -m unittest discover -s tests -v

Sends a DM, a group message, a shared file and a story (all end-to-end
encrypted, so their "content" here is ciphertext carrying distinctive text)
with a distinctive nickname, captures every push payload the server
builds, and checks that none of that (and no login, user id or conversation
id) appears in it. No network: the actual sender is replaced by a capture.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from tailgate.config import Config
from tailgate.app import create_app
from tailgate import push as pushmod
from e2ee_helpers import device_of, envelope, g_send, rand_id, register, upload

ORIGIN = "https://tailgate.test"
SENDER = "sender.person@example.com"
RECIPIENT = "recipient.person@example.com"
TEXT_DM = "zebra-marmalade-DM-90417"
TEXT_CHAT = "quartz-pelican-CHAT-55120"
NICKNAME = "Captain Wobblesworth"
GROUP_NAME = "Narwhal Supper Club"
FILENAME = "secret-plans-77342.png"
ENDPOINT = "https://web.push.apple.com/QH-test-endpoint-not-real"


class PushPrivacyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "allowlist.txt").write_text(f"{SENDER}\n{RECIPIENT}\n")
        (self.tmp / "rules.md").write_text("# Rules\n1. Be nice.\n")
        cfg = Config()
        cfg.public_origins = [ORIGIN]
        cfg.admin_login = "admin@example.com"
        cfg.allowlist_file = self.tmp / "allowlist.txt"
        cfg.rules_file = self.tmp / "rules.md"
        cfg.data_dir = self.tmp / "data"
        cfg.upload_dir = self.tmp / "data" / "uploads"
        self.cfg = cfg
        self.app, self.sio = create_app(cfg)
        self.captured: list[tuple[str, str, str]] = []
        # find the Push instance through the module-level hook used by tests
        self.push = pushmod.LAST_INSTANCE
        self.push.send_func = lambda sub, payload, kind: self.captured.append((sub["endpoint"], payload, kind))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def client(self, login):
        c = self.sio.test_client(self.app, headers={"Tailscale-User-Login": login, "Origin": ORIGIN})
        self.assertTrue(c.is_connected())
        self.assertTrue(c.emit("agree_rules", {"version": self.cfg.rules_version}, callback=True)["ok"])
        return c

    def group_with(self, sender, recipient):
        """The sender's group; the recipient accepts the invite. Returns the group id."""
        uid = next(u["uid"] for u in sender.emit("dm_contacts", callback=True)["users"] if u["name"] == "recipient.person")
        r = sender.emit("g_create", {"name": GROUP_NAME, "emoji": "🦭", "uids": [uid]}, callback=True)
        self.assertTrue(r["ok"], r)
        inv = recipient.emit("g_list", callback=True)["invites"][0]["id"]
        self.assertTrue(recipient.emit("g_invite_accept", {"invite": inv}, callback=True)["ok"])
        return r["group"]["id"]

    def wait_for(self, n, timeout=5.0):
        end = time.time() + timeout
        while len(self.captured) < n and time.time() < end:
            time.sleep(0.05)

    def test_payloads_carry_no_user_content(self):
        sender = self.client(SENDER)
        recipient = self.client(RECIPIENT)
        # the recipient's phone: subscribed, wants every type, app in the background
        r = recipient.emit("push_subscribe", {"endpoint": ENDPOINT, "keys": {"p256dh": "B" * 87, "auth": "A" * 22}}, callback=True)
        self.assertTrue(r["ok"] and r["subscribed"])
        self.assertTrue(recipient.emit("push_prefs", {"chat": True, "story": True}, callback=True)["ok"])
        recipient.emit("visibility", {"visible": False})

        self.assertTrue(sender.emit("set_nickname", {"nickname": NICKNAME}, callback=True)["ok"])
        uid = recipient.emit("dm_contacts", callback=True)["users"]
        target = next(u["uid"] for u in uid if u["name"] == NICKNAME)
        sender_users = sender.emit("dm_contacts", callback=True)["users"]
        conv = sender.emit("dm_open", {"uid": next(u["uid"] for u in sender_users if u["name"] == "recipient.person")}, callback=True)
        self.assertTrue(conv["ok"])
        conv_id = conv["conversation"]["id"]
        s_dev, r_dev = register(sender), register(recipient)   # DM text is end-to-end encrypted (Phase E1)
        env = envelope(conv_id, s_dev["device_id"], [s_dev["device_id"], r_dev["device_id"]], ciphertext=TEXT_DM.encode())
        self.assertTrue(sender.emit("dm_send", {"conv": conv_id, "envelope": env}, callback=True)["ok"])
        gid = self.group_with(sender, recipient)   # the invite itself pushes too
        sender.e2ee_dev, recipient.e2ee_dev = s_dev, r_dev   # group text is end-to-end encrypted too (Phase E2)
        self.assertTrue(g_send(sender, gid, ciphertext=TEXT_CHAT.encode())["ok"])

        # a shared file and a story (Phase E4), with the recipient in the audience
        http = self.app.test_client()
        aud = [next(u["uid"] for u in sender_users if u["name"] == "recipient.person")]
        for scope, kind, event in (("file", "file", "file_post"), ("story", "photo", "story_post")):
            att, _ = upload(http, SENDER, ORIGIN, {"scope": scope}, kind, 100)
            aad = {"v": 3, "scope": scope, "att": att, "sender_device": s_dev["device_id"], "client_id": rand_id(),
                   "ts": int(time.time() * 1000)}
            env = envelope("", s_dev["device_id"], [s_dev["device_id"], r_dev["device_id"]], aad=aad,
                           ciphertext=FILENAME.encode())
            r = sender.emit(event, {"att": att, "audience": aud, "envelope": env}, callback=True)
            self.assertTrue(r["ok"], r)

        self.wait_for(4)
        kinds = sorted(k for _, _, k in self.captured)
        self.assertEqual(kinds, ["chat", "dm", "invite", "story"])

        forbidden = [TEXT_DM, TEXT_CHAT, NICKNAME, FILENAME, "secret-plans", SENDER, RECIPIENT,
                     "sender.person", "recipient.person", "example.com", conv_id, target, gid, GROUP_NAME, "Narwhal", "🦭",
                     ENDPOINT, "Sam", "Wobble"]
        allowed_keys = {"title", "body", "tag", "url", "expires_at"}
        for endpoint, payload, kind in self.captured:
            self.assertEqual(endpoint, ENDPOINT)
            for bad in forbidden:
                self.assertNotIn(bad, payload, f"{kind} push leaked {bad!r}")
            data = json.loads(payload)
            self.assertEqual(set(data), allowed_keys)
            fixed = pushmod.PAYLOADS[kind]
            for k in ("title", "body", "tag", "url"):
                self.assertEqual(data[k], fixed[k])
            self.assertIn(data["url"], ("/#dms", "/#chat", "/#stories"))
            self.assertIsInstance(data["expires_at"], int)

    def test_sender_blocked_and_visible_get_nothing(self):
        sender = self.client(SENDER)
        recipient = self.client(RECIPIENT)
        recipient.emit("push_subscribe", {"endpoint": ENDPOINT, "keys": {"p256dh": "B" * 87, "auth": "A" * 22}}, callback=True)
        recipient.emit("push_prefs", {"chat": True}, callback=True)
        gid = self.group_with(sender, recipient)   # visible while accepting: no invite push
        device_of(sender), device_of(recipient)   # group text is end-to-end encrypted (Phase E2)
        def send(body):   # random-looking bytes padded past the 16-byte tag
            self.assertTrue(g_send(sender, gid, ciphertext=body.encode() + b"=" * 24)["ok"])
        # recipient has the app open and visible: no push
        send("hello")
        time.sleep(0.4)
        self.assertEqual(self.captured, [])
        # in the background, but they blocked the sender: still no push
        recipient.emit("visibility", {"visible": False})
        sender_uid = next(u["uid"] for u in recipient.emit("dm_contacts", callback=True)["users"] if u["name"] == "sender.person")
        self.assertTrue(recipient.emit("dm_block", {"uid": sender_uid}, callback=True)["ok"])
        send("hello again")
        time.sleep(0.4)
        self.assertEqual(self.captured, [])
        # unblocked but the group is muted: nothing
        self.assertTrue(recipient.emit("dm_unblock", {"uid": sender_uid}, callback=True)["ok"])
        self.assertTrue(recipient.emit("g_mute", {"group": gid, "muted": True}, callback=True)["ok"])
        send("muted")
        time.sleep(0.4)
        self.assertEqual(self.captured, [])
        self.assertTrue(recipient.emit("g_mute", {"group": gid, "muted": False}, callback=True)["ok"])
        # unmuted: one push; a burst right after collapses into it
        for i in range(3):
            send(f"burst {i}")
        self.wait_for(1)
        time.sleep(0.4)
        self.assertEqual([k for _, _, k in self.captured], ["chat"])

    def test_gone_subscription_is_deleted(self):
        recipient = self.client(RECIPIENT)
        recipient.emit("push_subscribe", {"endpoint": ENDPOINT, "keys": {"p256dh": "B" * 87, "auth": "A" * 22}}, callback=True)

        class Gone(Exception):
            response = type("R", (), {"status_code": 410})()

        def send(sub, payload, kind):
            raise Gone()
        self.push.send_func = send
        self.push.deliver(RECIPIENT, "test")
        self.assertEqual(self.push.db.push_subscriptions_for(RECIPIENT), [])

    def test_bad_endpoint_refused(self):
        recipient = self.client(RECIPIENT)
        for ep in ("http://web.push.apple.com/x", "https://169.254.169.254/latest", "https://evil.example/push",
                   "https://web.push.apple.com.evil.example/x"):
            r = recipient.emit("push_subscribe", {"endpoint": ep, "keys": {"p256dh": "B" * 87, "auth": "A" * 22}}, callback=True)
            self.assertFalse(r["ok"], ep)


if __name__ == "__main__":
    unittest.main()
