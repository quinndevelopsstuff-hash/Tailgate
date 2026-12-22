"""Phase E1: the key directory and encrypted DMs, from the server's side.

Run from the repo root:  .venv/bin/python -m unittest discover -s tests -v

The server can't read DMs, so what's tested here is everything it CAN
enforce: device bundles are signature-checked, at most 5 per person;
keys_for only answers participants of that DM; dm_send accepts only a
well-formed envelope addressed to exactly the two people's current
devices, written for this conversation by one of the sender's devices,
within the size caps; plaintext DM text is refused (and old plaintext DM
rows are deleted by the schema migration); removing someone from the
allowlist deletes their devices; reports of encrypted messages carry the
reporter's copy, flagged as such; and nothing from an envelope is logged.

The crypto itself (round trip, tampering, wrong device, replays) is in
tests/js/e2ee.test.js (and the key-change notices in tests/js/keywatch.test.js; E3 attachments
in tests/js/e3_attach.test.js and mp4strip.test.js; device key storage in devicestore.test.js),
run with Node; test_js_crypto_suite below runs them too when `node` is installed.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

from e2ee_helpers import b64, dm_enc, envelope, make_device, rand_id, register
from tailgate import db as dbmod
from tailgate.app import create_app
from tailgate.config import Config

ORIGIN = "https://tailgate.test"
ALICE = "alice@example.com"
BOB = "bob@example.com"
MALLORY = "mallory@example.com"   # on Orbit, not in Alice and Bob's DM
ADMIN = "admin@example.com"
SECRET = "meet me behind the old mill"
REPO = Path(__file__).resolve().parent.parent


class E2EETest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "allowlist.txt").write_text("\n".join([ALICE, BOB, MALLORY]) + "\n")
        (self.tmp / "rules.md").write_text("# Rules\n1. Be nice.\n")
        cfg = Config()
        cfg.public_origins = [ORIGIN]
        cfg.admin_login = ADMIN
        cfg.allowlist_file = self.tmp / "allowlist.txt"
        cfg.rules_file = self.tmp / "rules.md"
        cfg.data_dir = self.tmp / "data"
        cfg.upload_dir = self.tmp / "data" / "uploads"
        cfg.rate_limit_count = 200
        self.cfg = cfg
        self.app, self.sio = create_app(cfg)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers ----

    def client(self, login):
        c = self.sio.test_client(self.app, headers={"Tailscale-User-Login": login, "Origin": ORIGIN})
        self.assertTrue(c.is_connected())
        self.assertTrue(c.emit("agree_rules", {"version": self.cfg.rules_version}, callback=True)["ok"])
        c.get_received()
        return c

    @staticmethod
    def uid(c, login):
        name = login.split("@")[0]
        return next(u["uid"] for u in c.emit("dm_contacts", callback=True)["users"] if u["name"] == name)

    def conv(self, a, b_login):
        r = a.emit("dm_open", {"uid": self.uid(a, b_login)}, callback=True)
        self.assertTrue(r["ok"], r)
        return r["conversation"]["id"]

    @staticmethod
    def received(c, name):
        return [e["args"][0] for e in c.get_received() if e["name"] == name]

    def raw_db(self):
        return sqlite3.connect(self.cfg.data_dir / "tailgate.db")

    def pair(self):
        """Alice and Bob, each with one registered device, and their DM."""
        alice, bob = self.client(ALICE), self.client(BOB)
        a_dev, b_dev = register(alice), register(bob)
        alice.e2ee_dev, bob.e2ee_dev = a_dev, b_dev
        conv = self.conv(alice, BOB)
        alice.get_received(), bob.get_received()
        return alice, bob, a_dev, b_dev, conv

    # ---- 1. device registration ----

    def test_register_verifies_the_bundle_signature(self):
        alice = self.client(ALICE)
        dev = make_device()
        bad = dict(dev, bundle_sig=b64(os.urandom(64)))
        self.assertEqual(alice.emit("device_register", bad, callback=True)["error"], "bad_signature")
        other = make_device()
        swapped = dict(dev, x25519_pub=other["x25519_pub"])     # keys from another bundle
        self.assertEqual(alice.emit("device_register", swapped, callback=True)["error"], "bad_signature")
        later = dict(dev, created_at=dev["created_at"] + 1)        # signed fields can't change
        self.assertEqual(alice.emit("device_register", later, callback=True)["error"], "bad_signature")
        for broken in ({**dev, "device_id": "short"}, {**dev, "x25519_pub": dev["x25519_pub"] + "A"},
                       {**dev, "created_at": "soon"}, {**dev, "bundle_sig": dev["bundle_sig"] + "=="}, {}, None):
            r = alice.emit("device_register", broken, callback=True)
            self.assertFalse(r["ok"], broken)
        self.assertEqual(alice.emit("device_list", callback=True)["devices"], [])
        self.assertTrue(alice.emit("device_register", dev, callback=True)["ok"])
        self.assertTrue(alice.emit("device_register", dev, callback=True)["ok"])   # again: just last_seen
        devs = alice.emit("device_list", callback=True)["devices"]
        self.assertEqual([d["device_id"] for d in devs], [dev["device_id"]])

    def test_device_ids_belong_to_one_person(self):
        alice, mallory = self.client(ALICE), self.client(MALLORY)
        dev = register(alice)
        self.assertEqual(mallory.emit("device_register", dev, callback=True)["error"], "conflict")
        self.assertEqual(mallory.emit("device_remove", {"device_id": dev["device_id"]}, callback=True)["error"], "not_found")
        self.assertEqual(len(alice.emit("device_list", callback=True)["devices"]), 1)

    def test_sixth_device_is_refused_until_one_is_removed(self):
        alice = self.client(ALICE)
        devs = [register(alice) for _ in range(5)]
        r = alice.emit("device_register", make_device(), callback=True)
        self.assertEqual((r["ok"], r["error"], r["max"]), (False, "too_many_devices", 5))
        self.assertTrue(alice.emit("device_remove", {"device_id": devs[0]["device_id"]}, callback=True)["ok"])
        self.assertEqual(len(alice.emit("device_list", callback=True)["devices"]), 4)
        # a removed device can't come back under the same id: it must make a new identity
        self.assertEqual(alice.emit("device_register", devs[0], callback=True)["error"], "device_removed")
        self.assertTrue(alice.emit("device_register", make_device(), callback=True)["ok"])

    def test_partners_are_told_when_devices_change(self):
        alice, bob, a_dev, b_dev, conv = self.pair()
        register(bob)   # Bob's new phone
        self.assertIn({"conv": conv}, self.received(alice, "keys_changed"))
        # removing one tells them too
        self.assertTrue(bob.emit("device_remove", {"device_id": b_dev["device_id"]}, callback=True)["ok"])
        self.assertIn({"conv": conv}, self.received(alice, "keys_changed"))

    # ---- 2. keys_for ----

    def test_keys_for_only_answers_participants(self):
        alice, bob, a_dev, b_dev, conv = self.pair()
        mallory = self.client(MALLORY)
        register(mallory)
        r = alice.emit("keys_for", {"conv": conv}, callback=True)
        self.assertTrue(r["ok"])
        self.assertEqual({d["device_id"] for d in r["devices"]}, {a_dev["device_id"], b_dev["device_id"]})
        self.assertNotIn("login", json.dumps(r))
        self.assertNotIn("example.com", json.dumps(r))
        # Mallory is on Orbit but not in this DM: nothing, the same answer as a made-up id
        self.assertEqual(mallory.emit("keys_for", {"conv": conv}, callback=True), {"ok": False, "error": "not_found"})
        self.assertEqual(mallory.emit("keys_for", {"conv": rand_id()}, callback=True), {"ok": False, "error": "not_found"})
        for junk in (None, {}, {"conv": 5}, {"conv": ["x"]}):
            self.assertFalse(mallory.emit("keys_for", junk, callback=True)["ok"])
        # and the device directory isn't readable any other way
        self.assertEqual(self.received(mallory, "keys_changed"), [])

    # ---- 3/4. envelopes ----

    def test_encrypted_dm_round_trip_through_the_server(self):
        alice, bob, a_dev, b_dev, conv = self.pair()
        env = envelope(conv, a_dev["device_id"], [a_dev["device_id"], b_dev["device_id"]], ciphertext=SECRET.encode())
        r = alice.emit("dm_send", {"conv": conv, "envelope": env}, callback=True)
        self.assertTrue(r["ok"], r)
        live = self.received(bob, "dm_message")
        self.assertEqual(len(live), 1)
        self.assertEqual((live[0]["kind"], live[0]["body"], live[0]["envelope"]), ("enc", "", env))
        hist = bob.emit("dm_history", {"conv": conv}, callback=True)
        self.assertEqual(hist["messages"][-1]["envelope"], env)
        last = bob.emit("dm_list", callback=True)["conversations"][0]["last"]
        self.assertEqual(last["envelope"], env)
        # the database holds the envelope and nothing else readable
        body, kind, reply_to = self.raw_db().execute("SELECT body, kind, reply_to FROM dm_messages").fetchone()
        self.assertEqual((kind, reply_to, json.loads(body)), ("enc", None, env))

    def test_plaintext_dm_text_is_refused(self):
        alice, bob, a_dev, b_dev, conv = self.pair()
        r = alice.emit("dm_send", {"conv": conv, "body": SECRET}, callback=True)
        self.assertEqual(r, {"ok": False, "error": "encryption_required"})
        env = envelope(conv, a_dev["device_id"], [a_dev["device_id"], b_dev["device_id"]])
        self.assertEqual(alice.emit("dm_send", {"conv": conv, "body": SECRET, "envelope": env}, callback=True)["error"],
                         "encryption_required")
        self.assertEqual(self.received(bob, "dm_message"), [])

    def test_envelopes_must_address_exactly_the_current_devices(self):
        alice, bob, a_dev, b_dev, conv = self.pair()
        mallory = self.client(MALLORY)
        m_dev = register(mallory)
        A, B, M = a_dev["device_id"], b_dev["device_id"], m_dev["device_id"]

        def send(env):
            return alice.emit("dm_send", {"conv": conv, "envelope": env}, callback=True)

        self.assertEqual(send(envelope(conv, A, [A, B, rand_id()]))["error"], "unknown_device")   # made-up device
        self.assertEqual(send(envelope(conv, A, [A, B, M]))["error"], "unknown_device")           # someone else's device
        self.assertEqual(send(envelope(conv, A, [A]))["error"], "devices_changed")                # Bob's device left out
        self.assertEqual(send(envelope(conv, A, [B]))["error"], "devices_changed")                # own device left out
        self.assertEqual(send(envelope(conv, A, [A, B, B]))["error"], "bad_envelope")             # duplicate entry
        # the sender device must be one of the SENDER's devices
        self.assertEqual(send(envelope(conv, B, [A, B]))["error"], "unknown_device")
        self.assertEqual(send(envelope(conv, M, [A, B]))["error"], "unknown_device")
        # written for another conversation: refused (the phones check this too)
        other = self.conv(alice, MALLORY)
        self.assertEqual(send(envelope(other, A, [A, B]))["error"], "wrong_conversation")
        # a removed device can't be addressed any more
        b2 = register(bob)
        self.assertEqual(send(envelope(conv, A, [A, B]))["error"], "devices_changed")
        self.assertTrue(send(envelope(conv, A, [A, B, b2["device_id"]]))["ok"])
        self.assertTrue(bob.emit("device_remove", {"device_id": B}, callback=True)["ok"])
        self.assertEqual(send(envelope(conv, A, [A, B, b2["device_id"]]))["error"], "unknown_device")
        self.assertEqual(len(self.received(bob, "dm_message")), 1)

    def test_no_keys_and_no_device(self):
        alice, bob = self.client(ALICE), self.client(BOB)
        conv = self.conv(alice, BOB)
        env = envelope(conv, rand_id(), [rand_id()])
        self.assertEqual(alice.emit("dm_send", {"conv": conv, "envelope": env}, callback=True)["error"], "no_device")
        a = register(alice)
        env = envelope(conv, a["device_id"], [a["device_id"]])
        self.assertEqual(alice.emit("dm_send", {"conv": conv, "envelope": env}, callback=True)["error"], "no_keys")

    def test_oversized_and_malformed_envelopes_are_rejected(self):
        alice, bob, a_dev, b_dev, conv = self.pair()
        A, B = a_dev["device_id"], b_dev["device_id"]
        good = envelope(conv, A, [A, B])

        def send(env):
            return alice.emit("dm_send", {"conv": conv, "envelope": env}, callback=True)

        self.assertEqual(send(envelope(conv, A, [A, B], ciphertext=os.urandom(49 * 1024)))["error"], "too_long")
        too_big_aad = {"v": 1, "scope": "dm", "conv": conv, "sender_device": A, "client_id": rand_id(), "ts": 1, "pad": "x" * 600}
        self.assertEqual(send(envelope(conv, A, [A, B], aad=too_big_aad))["error"], "too_long")
        self.assertEqual(send(envelope(conv, A, [A] + [rand_id() for _ in range(11)]))["ok"], False)
        r0 = good["recipients"][0]
        broken = [
            {**good, "v": 2}, {**good, "v": "1"}, {**good, "nonce": b64(os.urandom(16))},
            {**good, "sig": b64(os.urandom(32))}, {**good, "ciphertext": b64(os.urandom(8))},
            {**good, "aad": "not base64!"}, {**good, "nonce": good["nonce"] + "="},
            {**good, "recipients": []}, {**good, "recipients": "x"}, {**good, "extra": 1},
            {k: v for k, v in good.items() if k != "sig"},
            {**good, "recipients": [{**r0, "wrapped": b64(os.urandom(47))}, good["recipients"][1]]},
            {**good, "recipients": [{**r0, "eph_pub": b64(os.urandom(31))}, good["recipients"][1]]},
            {**good, "recipients": [{**r0, "extra": "x"}, good["recipients"][1]]},
            envelope(conv, A, [A, B], aad={"v": 1, "scope": "group", "conv": conv, "sender_device": A, "client_id": rand_id(), "ts": 1}),
            envelope(conv, A, [A, B], aad={"v": 1, "scope": "dm", "conv": conv, "sender_device": A, "client_id": "short", "ts": 1}),
            envelope(conv, A, [A, B], aad={"v": 1, "scope": "dm", "conv": conv, "sender_device": A, "client_id": rand_id(), "ts": "now"}),
            "envelope", None, [good], {},
        ]
        for env in broken:
            r = send(env)
            self.assertFalse(r["ok"], env)
        # the whole event is capped too (Socket.IO's max_http_buffer_size)
        self.assertEqual(self.received(bob, "dm_message"), [])
        self.assertTrue(send(good)["ok"])

    def test_metadata_still_works_on_encrypted_messages(self):
        alice, bob, a_dev, b_dev, conv = self.pair()
        env = envelope(conv, a_dev["device_id"], [a_dev["device_id"], b_dev["device_id"]])
        r = alice.emit("dm_send", {"conv": conv, "envelope": env, "fuse": 600}, callback=True)
        self.assertTrue(r["ok"], r)
        msg = self.received(bob, "dm_message")[0]
        self.assertEqual(msg["data"], {"type": "text", "fuse": 600})   # server-visible, so it can delete on time
        self.assertLessEqual(msg["expires_at"] - msg["created_at"], 600 * 1000 + 50)
        self.assertTrue(dm_enc(bob, conv, event="dm_react", scope="react", target=r["id"])["ok"])
        self.assertTrue(bob.emit("dm_seen", {"conv": conv, "id": r["id"]}, callback=True) in (None, {"ok": True}))

    # ---- reports ----

    def test_reporting_an_encrypted_message_sends_the_reporters_copy(self):
        alice, bob, a_dev, b_dev, conv = self.pair()
        env = envelope(conv, a_dev["device_id"], [a_dev["device_id"], b_dev["device_id"]])
        mid = alice.emit("dm_send", {"conv": conv, "envelope": env}, callback=True)["id"]
        self.assertEqual(bob.emit("dm_report", {"conv": conv, "id": mid}, callback=True)["error"], "copy_required")
        self.assertFalse(bob.emit("dm_report", {"conv": conv, "id": mid, "copy": ""}, callback=True)["ok"])
        self.assertFalse(bob.emit("dm_report", {"conv": conv, "id": mid, "copy": 5}, callback=True)["ok"])
        self.assertTrue(bob.emit("dm_report", {"conv": conv, "id": mid, "copy": SECRET}, callback=True)["ok"])
        admin = self.client(ADMIN)
        reports = admin.emit("admin_state", callback=True)["reports"]
        self.assertEqual(len(reports), 1)
        self.assertEqual((reports[0]["body"], reports[0]["reporter_provided"]), (SECRET, True))
        self.assertNotIn(env["ciphertext"], json.dumps(reports))

    # ---- removal ----

    def test_removing_someone_deletes_their_devices(self):
        alice, bob, a_dev, b_dev, conv = self.pair()
        register(bob)
        admin = self.client(ADMIN)
        self.assertTrue(admin.emit("admin_remove_user", {"login": BOB}, callback=True)["ok"])
        n = self.raw_db().execute("SELECT COUNT(*) FROM devices WHERE login = ?", (BOB,)).fetchone()[0]
        self.assertEqual(n, 0)
        r = alice.emit("keys_for", {"conv": conv}, callback=True)
        self.assertEqual([d["device_id"] for d in r["devices"]], [a_dev["device_id"]])

    # ---- migration ----

    def test_migration_deletes_plaintext_dm_text(self):
        alice, bob, a_dev, b_dev, conv = self.pair()
        env = envelope(conv, a_dev["device_id"], [a_dev["device_id"], b_dev["device_id"]])
        self.assertTrue(alice.emit("dm_send", {"conv": conv, "envelope": env}, callback=True)["ok"])
        self.assertTrue(alice.emit("dm_post", {"conv": conv, "type": "dice", "dice": "d6"}, callback=True)["ok"])
        raw = self.raw_db()
        raw.execute("INSERT INTO dm_messages (id, conversation_id, author_login, body, created_at, expires_at, kind) "
                    "SELECT 'oldtext', conversation_id, author_login, ?, created_at, expires_at, 'text' FROM dm_messages LIMIT 1",
                    (SECRET,))
        raw.execute("PRAGMA user_version=7")
        raw.commit()
        raw.close()
        dbmod.Database(self.cfg.data_dir / "tailgate.db")   # reopen: runs the migration
        raw = self.raw_db()
        self.assertEqual(raw.execute("PRAGMA user_version").fetchone()[0], 12)
        kinds = sorted(k for (k,) in raw.execute("SELECT kind FROM dm_messages"))
        self.assertEqual(kinds, ["dice", "enc"])   # old plaintext text gone; the rest kept
        self.assertEqual(raw.execute("SELECT COUNT(*) FROM dm_messages WHERE body LIKE ?", ("%" + SECRET + "%",)).fetchone()[0], 0)

    # ---- logs ----

    def test_the_server_never_logs_envelope_contents(self):
        records = []

        class Grab(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage() + " " + repr(record.args))

        handler = Grab(level=logging.DEBUG)
        roots = [logging.getLogger(), logging.getLogger("tailgate"), logging.getLogger("socketio"), logging.getLogger("engineio")]
        old_levels = [lg.level for lg in roots]
        for lg in roots:
            lg.addHandler(handler)
            lg.setLevel(logging.DEBUG)
        try:
            alice, bob, a_dev, b_dev, conv = self.pair()
            A, B = a_dev["device_id"], b_dev["device_id"]
            sent = []
            for env in (envelope(conv, A, [A, B]), envelope(conv, A, [A, rand_id()]),
                        envelope(conv, A, [A, B], ciphertext=os.urandom(50 * 1024))):
                sent.append(env)
                alice.emit("dm_send", {"conv": conv, "envelope": env}, callback=True)
            mid = alice.emit("dm_send", {"conv": conv, "envelope": envelope(conv, A, [A, B])}, callback=True)["id"]
            bob.emit("dm_report", {"conv": conv, "id": mid, "copy": SECRET}, callback=True)
            bob.emit("dm_history", {"conv": conv}, callback=True)
        finally:
            for lg, lvl in zip(roots, old_levels):
                lg.removeHandler(handler)
                lg.setLevel(lvl)
        text = "\n".join(records)
        self.assertTrue(records)   # something was logged, e.g. "A device was added"
        for env in sent:
            for value in (env["ciphertext"][:40], env["aad"][:40], env["sig"][:40], env["nonce"],
                          env["recipients"][0]["wrapped"][:40], env["recipients"][0]["eph_pub"][:40]):
                self.assertNotIn(value, text)
        self.assertNotIn(SECRET, text)
        self.assertNotIn(base64.urlsafe_b64encode(SECRET.encode()).decode()[:20], text)

    # ---- the Node crypto suite ----

    def test_js_crypto_suite(self):
        node = shutil.which("node")
        files = ["e2ee.test.js", "e2ee_v2.test.js", "keywatch.test.js", "e3_attach.test.js", "mp4strip.test.js", "devicestore.test.js", "jpegstrip.test.js", "prekeys.test.js", "e4_shared.test.js", "e5_calls.test.js"]
        if not node:
            self.skipTest("node is not installed; run: node --test " + " ".join("tests/js/" + f for f in files))
        r = subprocess.run([node, "--test", *(str(REPO / "tests" / "js" / f) for f in files)],
                           capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-2000:])

if __name__ == "__main__":
    unittest.main()
