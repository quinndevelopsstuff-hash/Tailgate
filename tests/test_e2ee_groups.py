"""Phase E2: encrypted group chats, polls, plans, votes and reactions, from
the server's side.

Run from the repo root:  .venv/bin/python -m unittest discover -s tests -v

The server can't read any of it, so what's tested is what it CAN enforce:
plaintext is refused everywhere it used to be accepted; a group envelope
must be addressed to exactly the active devices of the current members (an
extra device, a missing one, a removed member's or a non-member's are each
refused, with "members_changed" / "devices_changed" / "unknown_device" so the
phone refetches keys and retries); non-members get nothing (keys, sending,
votes, reactions); one encrypted vote and reaction row per person, replaced;
closed polls and messages of other groups refuse votes; a new member's
history starts when they joined; the E2 migration wipes plaintext group
text/polls/plans and every plaintext vote and reaction (attachments and dice
stay); reports carry the reporter's copy; and the log never holds envelope
contents. The crypto itself is in tests/js/e2ee_v2.test.js.
"""

from __future__ import annotations

import json
import logging
import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from e2ee_helpers import (b64, device_of, dm_enc, envelope, envelope_v2, g_post, g_react, g_send, g_vote,
                          group_devices, rand_id, register)
from tailgate import db as dbmod, e2ee as e2eemod
from tailgate.app import create_app
from tailgate.config import Config

ORIGIN = "https://tailgate.test"
ALICE = "alice@example.com"       # owner
BOB = "bob@example.com"           # member
CAROL = "carol@example.com"       # joins later
MALLORY = "mallory@example.com"   # on Orbit, never in the group
ADMIN = "admin@example.com"
SECRET = "otter-saxophone-77120"


class E2EEGroupsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "allowlist.txt").write_text("\n".join([ALICE, BOB, CAROL, MALLORY]) + "\n")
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

    def client(self, login, device=True):
        c = self.sio.test_client(self.app, headers={"Tailscale-User-Login": login, "Origin": ORIGIN})
        self.assertTrue(c.is_connected())
        self.assertTrue(c.emit("agree_rules", {"version": self.cfg.rules_version}, callback=True)["ok"])
        if device:
            device_of(c)
        c.get_received()
        return c

    @staticmethod
    def uid(c, login):
        name = login.split("@")[0]
        return next(u["uid"] for u in c.emit("dm_contacts", callback=True)["users"] if u["name"] == name)

    def group(self, owner, *members):
        r = owner.emit("g_create", {"name": "Crew", "emoji": "", "uids": [self.uid(owner, m.login) for m in members]},
                       callback=True)
        self.assertTrue(r["ok"], r)
        for m in members:
            self.join(m)
        return r["group"]["id"]

    def join(self, c):
        inv = c.emit("g_list", callback=True)["invites"][0]["id"]
        self.assertTrue(c.emit("g_invite_accept", {"invite": inv}, callback=True)["ok"])

    def trio(self):
        """Alice owns a group with Bob in it, each with one device; Mallory is outside."""
        alice, bob, mallory = self.client(ALICE), self.client(BOB), self.client(MALLORY)
        alice.login, bob.login, mallory.login = ALICE, BOB, MALLORY
        gid = self.group(alice, bob)
        for c in (alice, bob, mallory):
            c.get_received()
        return alice, bob, mallory, gid

    @staticmethod
    def received(c, name):
        return [e["args"][0] for e in c.get_received() if e["name"] == name]

    def raw_db(self):
        return sqlite3.connect(self.cfg.data_dir / "tailgate.db")

    def dev(self, c):
        return c.e2ee_dev["device_id"]

    # ---- 1. plaintext is refused ----

    def test_plaintext_is_refused_everywhere(self):
        alice, bob, _m, gid = self.trio()
        er = {"ok": False, "error": "encryption_required"}
        self.assertEqual(alice.emit("g_send", {"group": gid, "body": SECRET}, callback=True), er)
        for d in ({"type": "poll", "question": SECRET, "options": ["a", "b"]}, {"type": "plan", "title": SECRET}):
            self.assertEqual(alice.emit("g_post", {"group": gid, **d}, callback=True), er)
        mid = g_send(alice, gid)["id"]
        poll = g_post(alice, gid, "poll")["id"]
        self.assertEqual(bob.emit("g_vote", {"group": gid, "id": poll, "choice": 0}, callback=True), er)
        self.assertEqual(bob.emit("g_react", {"group": gid, "id": mid, "emoji": "❤️"}, callback=True), er)
        # DMs: polls, plans, votes and reactions too (text since E1)
        conv = alice.emit("dm_open", {"uid": self.uid(alice, BOB)}, callback=True)["conversation"]["id"]
        for d in ({"type": "poll", "question": SECRET, "options": ["a", "b"]}, {"type": "plan", "title": SECRET}):
            self.assertEqual(alice.emit("dm_post", {"conv": conv, **d}, callback=True), er)
        dpoll = dm_enc(alice, conv, event="dm_post", type="poll")["id"]
        self.assertEqual(bob.emit("dm_vote", {"conv": conv, "id": dpoll, "choice": 0}, callback=True), er)
        self.assertEqual(bob.emit("dm_react", {"conv": conv, "id": dpoll, "emoji": "❤️"}, callback=True), er)
        # an E1 (v1) envelope can't be used in a group, nor for DM polls
        v1 = envelope(gid, self.dev(alice), group_devices(alice, gid))
        self.assertEqual(alice.emit("g_send", {"group": gid, "envelope": v1}, callback=True)["error"], "bad_envelope")
        v1 = envelope(conv, self.dev(alice), [self.dev(alice), self.dev(bob)])
        self.assertEqual(alice.emit("dm_post", {"conv": conv, "type": "poll", "envelope": v1}, callback=True)["error"],
                         "bad_envelope")
        # nothing plaintext was stored
        raw = self.raw_db()
        self.assertEqual(raw.execute("SELECT COUNT(*) FROM g_messages WHERE body LIKE ?", (f"%{SECRET}%",)).fetchone()[0], 0)
        kinds = {k for (k,) in raw.execute("SELECT kind FROM g_messages WHERE kind != 'system'")}
        self.assertEqual(kinds, {"enc"})

    # ---- 2. recipients: exactly the current members' active devices ----

    def test_group_envelopes_address_exactly_the_current_members_devices(self):
        alice, bob, mallory, gid = self.trio()
        bob_laptop = self.client(BOB, device=False)
        bob_laptop.login = BOB
        bob_laptop.e2ee_dev = register(bob_laptop)   # Bob now has two devices
        everyone = group_devices(alice, gid)
        self.assertEqual(len(everyone), 3)
        send = lambda ids: g_send(alice, gid, recipients=ids)
        self.assertTrue(send(everyone)["ok"])
        # a missing device (one of Bob's two)
        self.assertEqual(send([d for d in everyone if d != self.dev(bob_laptop)])["error"], "devices_changed")
        # a device id nobody registered
        self.assertEqual(send(everyone + [rand_id()])["error"], "unknown_device")
        # a non-member's device
        self.assertEqual(send(everyone + [self.dev(mallory)])["error"], "members_changed")
        # a member left out entirely (as if the sender's member list were stale)
        self.assertEqual(send([d for d in everyone if d not in (self.dev(bob), self.dev(bob_laptop))])["error"],
                         "members_changed")
        # a removed member's devices
        carol = self.client(CAROL)
        carol.login = CAROL
        self.assertTrue(alice.emit("g_invite", {"group": gid, "uids": [self.uid(alice, CAROL)]}, callback=True)["ok"])
        self.join(carol)
        with_carol = group_devices(alice, gid)
        self.assertTrue(send(with_carol)["ok"])
        self.assertTrue(alice.emit("g_remove", {"group": gid, "uid": self.uid(alice, CAROL)}, callback=True)["ok"])
        self.assertEqual(send(with_carol)["error"], "members_changed")
        self.assertTrue(send(group_devices(alice, gid))["ok"])
        # a removed DEVICE: Bob drops his laptop; still addressing it fails
        self.assertTrue(bob.emit("device_remove", {"device_id": self.dev(bob_laptop)}, callback=True)["ok"])
        self.assertEqual(send(everyone)["error"], "unknown_device")
        self.assertTrue(send(group_devices(alice, gid))["ok"])
        # the sender's device must be one of the sender's own, active
        env = envelope_v2("group", gid, self.dev(bob), group_devices(alice, gid))
        self.assertEqual(alice.emit("g_send", {"group": gid, "envelope": env}, callback=True)["error"], "unknown_device")
        # written for another group
        other = self.group(alice, bob)
        env = envelope_v2("group", other, self.dev(alice), group_devices(alice, gid))
        self.assertEqual(alice.emit("g_send", {"group": gid, "envelope": env}, callback=True)["error"],
                         "wrong_conversation")
        # a message envelope can't be used as a vote and vice versa
        env = envelope_v2("dm", gid, self.dev(alice), group_devices(alice, gid))
        self.assertEqual(alice.emit("g_send", {"group": gid, "envelope": env}, callback=True)["error"], "bad_envelope")

    def test_a_member_without_keys_blocks_sending(self):
        alice = self.client(ALICE)
        alice.login = ALICE
        newbie = self.client(BOB, device=False)
        newbie.login = BOB
        gid = self.group(alice, newbie)
        r = g_send(alice, gid)
        self.assertEqual(r["error"], "no_keys")   # no plaintext fallback, ever
        newbie.e2ee_dev = register(newbie)
        self.assertTrue(g_send(alice, gid)["ok"])

    def test_keys_changed_reaches_the_group(self):
        alice, bob, _m, gid = self.trio()
        register(self.client(BOB, device=False))
        self.assertIn({"group": gid}, self.received(alice, "keys_changed"))

    # ---- 3. non-members get nothing ----

    def test_non_members_cant_fetch_keys_send_vote_or_react(self):
        alice, bob, mallory, gid = self.trio()
        mid = g_send(alice, gid)["id"]
        poll = g_post(alice, gid, "poll")["id"]
        mallory.get_received()
        nf = {"ok": False, "error": "not_found"}
        env = envelope_v2("group", gid, self.dev(mallory), group_devices(alice, gid) + [self.dev(mallory)])
        self.assertEqual(mallory.emit("g_keys_for", {"group": gid}, callback=True), nf)
        self.assertEqual(mallory.emit("g_send", {"group": gid, "envelope": env}, callback=True), nf)
        self.assertEqual(mallory.emit("g_post", {"group": gid, "type": "poll", "envelope": env}, callback=True), nf)
        self.assertEqual(mallory.emit("g_vote", {"group": gid, "target": poll, "envelope": env}, callback=True), nf)
        self.assertEqual(mallory.emit("g_react", {"group": gid, "target": mid, "envelope": env}, callback=True), nf)
        self.assertEqual(mallory.emit("g_report", {"group": gid, "id": mid, "copy": "x"}, callback=True), nf)
        for bad in (None, 5, "A" * 24, {"$ne": 1}):
            self.assertEqual(mallory.emit("g_keys_for", {"group": bad}, callback=True), nf)
        self.assertEqual(mallory.get_received(), [])
        # Bob's sockets did get the content, Mallory's none of it
        g_vote(bob, gid, poll)
        g_react(bob, gid, mid)
        self.assertEqual(mallory.get_received(), [])

    # ---- 4. votes and reactions ----

    def test_one_vote_and_one_reaction_row_per_person_replaced(self):
        alice, bob, _m, gid = self.trio()
        poll = g_post(alice, gid, "poll")["id"]
        for _ in range(3):
            self.assertTrue(g_vote(bob, gid, poll)["ok"])
            self.assertTrue(g_react(bob, gid, poll)["ok"])
        self.assertTrue(g_vote(alice, gid, poll)["ok"])
        raw = self.raw_db()
        rows = raw.execute("SELECT login, kind, envelope FROM g_enc_extras ORDER BY login, kind").fetchall()
        self.assertEqual([(r[0], r[1]) for r in rows], [(ALICE, "vote"), (BOB, "react"), (BOB, "vote")])
        # the stored one is the newest
        live = [e for e in self.received(alice, "g_extra") if e["author"] == self.uid(alice, BOB) and e["kind"] == "vote"]
        self.assertEqual(json.loads(rows[2][2])["aad"], live[-1]["envelope"]["aad"])
        hist = next(m for m in bob.emit("g_history", {"group": gid}, callback=True)["messages"] if m["id"] == poll)
        self.assertEqual(len(hist["sealed_votes"]), 2)
        self.assertEqual(len(hist["sealed_reactions"]), 1)
        self.assertNotIn(BOB, json.dumps(hist))   # opaque ids, never logins

    def test_votes_on_closed_polls_and_wrong_targets_are_refused(self):
        alice, bob, _m, gid = self.trio()
        poll = g_post(alice, gid, "poll")["id"]
        self.assertTrue(g_vote(bob, gid, poll)["ok"])
        self.assertTrue(alice.emit("g_poll_close", {"group": gid, "id": poll}, callback=True)["ok"])
        self.assertEqual(g_vote(bob, gid, poll)["error"], "closed")
        self.assertTrue(g_react(bob, gid, poll)["ok"])   # reacting to a closed poll is fine
        # the target must exist in THIS group
        other = self.group(alice, bob)
        elsewhere = g_post(alice, other, "poll")["id"]
        self.assertEqual(g_vote(bob, gid, elsewhere)["error"], "not_found")
        self.assertEqual(g_react(bob, gid, elsewhere)["error"], "not_found")
        # and the envelope's target must be the message it's sent for
        open_poll = g_post(alice, gid, "poll")["id"]
        env = envelope_v2("vote", gid, self.dev(bob), group_devices(bob, gid), group=True, target=poll)
        self.assertEqual(bob.emit("g_vote", {"group": gid, "target": open_poll, "envelope": env}, callback=True)["error"],
                         "wrong_target")
        # a reaction envelope isn't a vote
        env = envelope_v2("react", gid, self.dev(bob), group_devices(bob, gid), group=True, target=open_poll)
        self.assertEqual(bob.emit("g_vote", {"group": gid, "target": open_poll, "envelope": env}, callback=True)["error"],
                         "bad_envelope")
        # text and dice aren't votable; system lines take no reactions
        text = g_send(alice, gid)["id"]
        dice = alice.emit("g_post", {"group": gid, "type": "dice", "dice": "coin"}, callback=True)["id"]
        self.assertEqual(g_vote(bob, gid, text)["error"], "not_votable")
        self.assertEqual(g_vote(bob, gid, dice)["error"], "not_votable")
        self.assertTrue(g_react(bob, gid, dice)["ok"])
        sys_id = next(m["id"] for m in alice.emit("g_history", {"group": gid}, callback=True)["messages"]
                      if m["kind"] == "system")
        self.assertEqual(g_react(bob, gid, sys_id)["error"], "not_found")

    # ---- 5. new members ----

    def test_a_new_members_history_starts_when_they_joined(self):
        alice, bob, _m, gid = self.trio()
        before = g_send(alice, gid)["id"]
        poll = g_post(alice, gid, "poll")["id"]
        time.sleep(0.01)
        carol = self.client(CAROL)
        self.assertTrue(alice.emit("g_invite", {"group": gid, "uids": [self.uid(alice, CAROL)]}, callback=True)["ok"])
        self.join(carol)
        after = g_send(alice, gid)["id"]
        hist = carol.emit("g_history", {"group": gid}, callback=True)
        ids = [m["id"] for m in hist["messages"]]
        self.assertNotIn(before, ids)
        self.assertNotIn(poll, ids)
        self.assertIn(after, ids)
        self.assertTrue(hist["group"]["joined_later"])
        self.assertFalse(alice.emit("g_history", {"group": gid}, callback=True)["group"]["joined_later"])
        # nor can she vote on, react to or report what she can't see
        self.assertEqual(g_vote(carol, gid, poll)["error"], "not_found")
        self.assertEqual(g_react(carol, gid, before)["error"], "not_found")
        self.assertEqual(carol.emit("g_report", {"group": gid, "id": before, "copy": "x"}, callback=True)["error"],
                         "not_found")
        # the Chats list preview is hers too: the latest message she can see
        alice.emit("g_seen", {"group": gid, "id": after}, callback=True)
        g = next(x for x in carol.emit("g_list", callback=True)["groups"] if x["id"] == gid)
        self.assertEqual(g["last"]["id"], after)

    def test_history_carries_only_the_readers_recipient_entries(self):
        alice, bob, _m, gid = self.trio()
        mid = g_send(alice, gid)["id"]
        live = self.received(bob, "g_message")[-1]
        self.assertEqual(len(live["envelope"]["recipients"]), 2)   # the room gets every entry
        msg = next(m for m in bob.emit("g_history", {"group": gid}, callback=True)["messages"] if m["id"] == mid)
        self.assertEqual([r["device_id"] for r in msg["envelope"]["recipients"]], [self.dev(bob)])
        for k in ("aad", "nonce", "ciphertext", "sig"):
            self.assertEqual(msg["envelope"][k], live["envelope"][k])   # still verifiable
        g = next(x for x in bob.emit("g_list", callback=True)["groups"] if x["id"] == gid)
        self.assertEqual([r["device_id"] for r in g["last"]["envelope"]["recipients"]], [self.dev(bob)])

    # ---- 6. size ----

    def test_group_envelope_cap(self):
        alice, bob, _m, gid = self.trio()
        ids = group_devices(alice, gid)
        big = lambda n: envelope_v2("group", gid, self.dev(alice), ids, ciphertext=b"x" * n)
        # over the DM cap (64 KB) but under the group cap (76 KB): fine in a group
        self.assertTrue(alice.emit("g_send", {"group": gid, "envelope": big(47 * 1024)}, callback=True)["ok"])
        conv = alice.emit("dm_open", {"uid": self.uid(alice, BOB)}, callback=True)["conversation"]["id"]
        denv = envelope_v2("dm", conv, self.dev(alice), [self.dev(alice), self.dev(bob)], ciphertext=b"x" * 50 * 1024)
        self.assertEqual(alice.emit("dm_send", {"conv": conv, "envelope": denv}, callback=True)["error"], "too_long")
        # and a group envelope past 76 KB is refused
        env = big(40 * 1024)
        env["recipients"] = env["recipients"] * 1 + [
            {"device_id": rand_id(), "eph_pub": b64(b"\0" * 32), "wrap_nonce": b64(b"\0" * 12), "wrapped": b64(b"\0" * 48)}
            for _ in range(240)]
        self.assertGreater(len(json.dumps(env)), e2eemod.MAX_GROUP_ENVELOPE_BYTES)
        self.assertEqual(alice.emit("g_send", {"group": gid, "envelope": env}, callback=True)["error"], "too_long")
        # 251 recipients is over the count cap even when small
        env = envelope_v2("group", gid, self.dev(alice), [rand_id() for _ in range(251)])
        ok, err = e2eemod.check_envelope(env, gid, {self.dev(alice)}, set(), scope="group")
        self.assertEqual(err, "too_long")

    # ---- 7. reports ----

    def test_reporting_an_encrypted_group_message_sends_the_reporters_copy(self):
        alice, bob, _m, gid = self.trio()
        mid = g_send(alice, gid)["id"]
        self.assertEqual(bob.emit("g_report", {"group": gid, "id": mid}, callback=True)["error"], "copy_required")
        self.assertFalse(bob.emit("g_report", {"group": gid, "id": mid, "copy": " "}, callback=True)["ok"])
        self.assertTrue(bob.emit("g_report", {"group": gid, "id": mid, "copy": SECRET}, callback=True)["ok"])
        reports = self.client(ADMIN, device=False).emit("admin_state", callback=True)["reports"]
        self.assertEqual([(r["body"], r["reporter_provided"], r["source"]) for r in reports], [(SECRET, True, "group")])

    # ---- 8. migration ----

    def test_migration_wipes_plaintext_and_keeps_attachments_and_dice(self):
        alice, bob, _m, gid = self.trio()
        conv = alice.emit("dm_open", {"uid": self.uid(alice, BOB)}, callback=True)["conversation"]["id"]
        dm_enc(alice, conv)   # E1/E2 encrypted DM text: kept
        alice.emit("dm_post", {"conv": conv, "type": "dice", "dice": "d6"}, callback=True)
        alice.emit("g_post", {"group": gid, "type": "dice", "dice": "d6"}, callback=True)
        enc = g_send(alice, gid)["id"]
        raw = self.raw_db()
        t = int(time.time() * 1000)
        exp = t + 3600_000
        for i, kind in enumerate(("text", "poll", "plan", "photo", "voice")):
            raw.execute("INSERT INTO g_messages (id, group_id, author_login, body, created_at, expires_at, kind) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)", (f"g{i}xxxxxxxxxx", gid, ALICE, SECRET, t, exp, kind))
            raw.execute("INSERT INTO dm_messages (id, conversation_id, author_login, body, created_at, expires_at, kind) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)", (f"d{i}xxxxxxxxxx", conv, ALICE, SECRET, t, exp, kind))
        gphoto = raw.execute("SELECT seq FROM g_messages WHERE kind = 'photo'").fetchone()[0]
        dphoto = raw.execute("SELECT seq FROM dm_messages WHERE kind = 'photo'").fetchone()[0]
        raw.execute("INSERT INTO g_reactions VALUES (?, ?, ?, ?)", (gphoto, BOB, "❤️", t))
        raw.execute("INSERT INTO g_msg_votes VALUES (?, ?, ?, ?)", (gphoto, BOB, "0", t))
        raw.execute("INSERT INTO dm_reactions VALUES (?, ?, ?, ?)", (dphoto, BOB, "❤️", t))
        raw.execute("INSERT INTO dm_msg_votes VALUES (?, ?, ?, ?)", (dphoto, BOB, "in", t))
        raw.execute("PRAGMA user_version=8")
        raw.commit()
        raw.close()
        dbmod.Database(self.cfg.data_dir / "tailgate.db")   # reopen: runs the migration
        raw = self.raw_db()
        self.assertEqual(raw.execute("PRAGMA user_version").fetchone()[0], 9)
        gk = sorted(k for (k,) in raw.execute("SELECT kind FROM g_messages WHERE kind != 'system'"))
        dk = sorted(k for (k,) in raw.execute("SELECT kind FROM dm_messages"))
        self.assertEqual(gk, ["dice", "enc", "photo", "voice"])
        self.assertEqual(dk, ["dice", "enc", "photo", "voice"])
        for table in ("g_reactions", "g_msg_votes", "dm_reactions", "dm_msg_votes"):
            self.assertEqual(raw.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0, table)
        self.assertEqual(raw.execute("SELECT id FROM g_messages WHERE kind = 'enc'").fetchone()[0], enc)

    # ---- 9. logs ----

    def test_the_server_never_logs_envelope_contents(self):
        records = []

        class Grab(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage() + " " + json.dumps(record.args, default=str))

        handler = Grab(level=logging.DEBUG)
        root = logging.getLogger()
        root.addHandler(handler)
        old = root.level
        root.setLevel(logging.DEBUG)
        try:
            alice, bob, _m, gid = self.trio()
            ids = group_devices(alice, gid)
            env = envelope_v2("group", gid, self.dev(alice), ids, ciphertext=SECRET.encode() * 3)
            mid = alice.emit("g_send", {"group": gid, "envelope": env}, callback=True)["id"]
            alice.emit("g_send", {"group": gid, "envelope": {**env, "sig": "!!"}}, callback=True)   # refused
            poll = g_post(alice, gid, "poll")["id"]
            g_vote(bob, gid, poll)
            g_react(bob, gid, mid)
            bob.emit("g_report", {"group": gid, "id": mid, "copy": SECRET}, callback=True)
        finally:
            root.removeHandler(handler)
            root.setLevel(old)
        blob = "\n".join(records)
        for needle in (env["ciphertext"], env["aad"], env["sig"], env["recipients"][0]["wrapped"], SECRET):
            self.assertNotIn(needle, blob)


if __name__ == "__main__":
    unittest.main()
