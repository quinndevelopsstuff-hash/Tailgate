"""Phase E3.5: daily keys (signed prekeys) and envelope v3, server side.

The server checks each daily key's signature against the device's
registered identity key, its 24-hour window and the per-device limit; hands
out only each device's CURRENT daily key (with the server's time); requires
envelopes to name exactly the non-stale active devices, each with its
current daily key; refuses v1/v2 for anything new; and deletes public daily
keys when their window ends, when the device is removed, and when its owner
is. The phone side (signing, wrapping, deleting private keys) is tested
with Node in tests/js/prekeys.test.js.
"""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import tailgate.app as appmod
from e2ee_helpers import (DAY_MS, PREKEYS, b64, device_of, envelope, envelope_v2, make_device, make_prekey,
                          rand_id, register, upload_prekeys)
from tailgate.app import create_app
from tailgate.config import Config

ORIGIN = "https://tailgate.test"
ALICE, BOB, MALLORY, ADMIN = "alice@example.com", "bob@example.com", "mallory@example.com", "admin@example.com"
HOUR = 60 * 60 * 1000


def now() -> int:
    return int(time.time() * 1000)


class PrekeyTest(unittest.TestCase):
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
        cfg.rate_limit_count = 500
        self.cfg = cfg
        self.app, self.sio = create_app(cfg)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers ----

    def client(self, login, device=True, prekeys=True):
        c = self.sio.test_client(self.app, headers={"Tailscale-User-Login": login, "Origin": ORIGIN})
        self.assertTrue(c.is_connected())
        self.assertTrue(c.emit("agree_rules", {"version": self.cfg.rules_version}, callback=True)["ok"])
        c.login = login
        if device:
            c.e2ee_dev = register(c, prekeys=prekeys)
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

    def group(self, owner, *members):
        r = owner.emit("g_create", {"name": "Crew", "emoji": "", "uids": [self.uid(owner, m.login) for m in members]},
                       callback=True)
        self.assertTrue(r["ok"], r)
        for m in members:
            inv = m.emit("g_list", callback=True)["invites"][0]["id"]
            self.assertTrue(m.emit("g_invite_accept", {"invite": inv}, callback=True)["ok"])
        return r["group"]["id"]

    def raw_db(self):
        return sqlite3.connect(self.cfg.data_dir / "tailgate.db")

    @staticmethod
    def dev(c):
        return c.e2ee_dev["device_id"]

    def week(self, device_id, start=None):
        """8 back-to-back windows, the first containing now."""
        start = start if start is not None else now() - 60_000
        return [make_prekey(device_id, start + i * DAY_MS) for i in range(8)]

    def dm_send(self, c, conv, ids, **kw):
        return c.emit("dm_send", {"conv": conv, "envelope": envelope_v2("dm", conv, self.dev(c), ids, **kw)},
                      callback=True)

    # ---- 1. uploading daily keys ----

    def test_upload_checks_signature_owner_window_and_limit(self):
        alice, bob = self.client(ALICE), self.client(BOB, prekeys=False)
        A, B = self.dev(alice), self.dev(bob)
        up = lambda c, pks: c.emit("prekeys_upload", {"prekeys": pks}, callback=True)
        nb = now() + DAY_MS
        # a bad signature: made by another key, or a field changed after signing
        self.assertEqual(up(alice, [make_prekey(A, nb, key=Ed25519PrivateKey.generate())])["error"], "bad_signature")
        tampered = make_prekey(A, nb)
        tampered["x25519_pub"] = make_prekey(A, nb)["x25519_pub"]
        self.assertEqual(up(alice, [tampered])["error"], "bad_signature")
        shifted = make_prekey(A, nb)
        shifted["not_before"] += 1000
        shifted["not_after"] += 1000
        self.assertEqual(up(alice, [shifted])["error"], "bad_signature")
        # someone else's device (signed with that device's real key), or a made-up one
        self.assertEqual(up(alice, [make_prekey(B, nb)])["error"], "unknown_device")
        stranger = make_device()
        self.assertEqual(up(alice, [make_prekey(stranger["device_id"], nb)])["error"], "unknown_device")
        # one batch is for one device
        self.assertEqual(up(alice, [make_prekey(A, nb), make_prekey(B, nb + DAY_MS)])["error"], "bad_request")
        # the window is exactly 24 hours
        for w in (DAY_MS - 1, DAY_MS + 1, 12 * HOUR, 0):
            self.assertEqual(up(alice, [make_prekey(A, nb, window=w)])["error"], "bad_window", w)
        # it hasn't ended (so started under a day ago) and starts no later than 8 days ahead
        self.assertEqual(up(alice, [make_prekey(A, now() - DAY_MS - 60_000)])["error"], "bad_window")
        self.assertEqual(up(alice, [make_prekey(A, now() + 8 * DAY_MS + 60_000)])["error"], "bad_window")
        self.assertTrue(up(alice, [make_prekey(A, now() + 8 * DAY_MS - 60_000)])["ok"])
        # malformed
        for bad in ({**make_prekey(A, nb), "extra": 1}, {**make_prekey(A, nb), "prekey_id": "short"},
                    {**make_prekey(A, nb), "not_before": str(nb)}, {**make_prekey(A, nb), "sig": "!!"}):
            self.assertEqual(up(alice, [bad])["error"], "bad_request")
        self.assertEqual(alice.emit("prekeys_upload", {"prekeys": "x"}, callback=True)["error"], "bad_request")
        self.assertEqual(up(alice, self.week(A) + [make_prekey(A)])["error"], "bad_request")   # 9 in one batch

    def test_at_most_eight_unexpired_and_no_overlap(self):
        bob = self.client(BOB, prekeys=False)
        B = self.dev(bob)
        week = self.week(B)
        self.assertTrue(upload_prekeys(bob, week)["ok"])
        # re-uploading the same keys is fine (a retried upload)
        self.assertTrue(upload_prekeys(bob, week[:3])["ok"])
        # a 9th unexpired key is refused, even back to back
        self.assertEqual(upload_prekeys(bob, [make_prekey(B, week[-1]["not_after"])])["error"], "too_many_prekeys")
        # windows may overlap by at most 5 minutes
        fresh = self.client(MALLORY, prekeys=False)
        M = self.dev(fresh)
        nb = now()
        self.assertTrue(upload_prekeys(fresh, [make_prekey(M, nb)])["ok"])
        self.assertTrue(upload_prekeys(fresh, [make_prekey(M, nb + DAY_MS - 5 * 60_000)])["ok"])
        self.assertEqual(upload_prekeys(fresh, [make_prekey(M, nb + 2 * DAY_MS - 6 * 60_000 - 5 * 60_000)])["error"],
                         "overlap")
        # the same prekey_id with other contents
        p = make_prekey(M, nb + 2 * DAY_MS)
        self.assertTrue(upload_prekeys(fresh, [p])["ok"])
        self.assertEqual(upload_prekeys(fresh, [make_prekey(M, nb + 3 * DAY_MS, prekey_id=p["prekey_id"])])["error"],
                         "conflict")
        # an empty batch just gives the server's time
        r = fresh.emit("prekeys_upload", {"prekeys": []}, callback=True)
        self.assertTrue(r["ok"])
        self.assertLess(abs(r["server_time"] - now()), 5000)

    def test_reupload_of_an_hour_old_key_with_a_new_one_is_accepted(self):
        """The top-up bug: the phone re-sent today's key (by then more than
        an hour into its window) with a new day, and the window check refused
        the whole batch, so no new days were ever added."""
        bob = self.client(BOB, prekeys=False)
        B = self.dev(bob)
        t0 = now()
        today = make_prekey(B, t0 - 59 * 60_000)
        tomorrow = make_prekey(B, today["not_after"])
        self.assertTrue(upload_prekeys(bob, [today, tomorrow])["ok"])
        later = t0 + 2 * 60 * 60_000
        day3 = make_prekey(B, tomorrow["not_after"])
        with mock.patch.object(appmod, "now_ms", lambda: later):
            r = upload_prekeys(bob, [today, tomorrow, day3])
            self.assertTrue(r["ok"], r)
            # a genuinely new key still gets the window check
            stale_new = make_prekey(B, later - 10 * DAY_MS)
            self.assertEqual(upload_prekeys(bob, [today, stale_new])["error"], "bad_window")
        ids = [row[0] for row in self.raw_db().execute(
            "SELECT prekey_id FROM prekeys WHERE device_id = ? ORDER BY not_before", (B,))]
        self.assertEqual(ids, [today["prekey_id"], tomorrow["prekey_id"], day3["prekey_id"]])

    def test_a_never_uploaded_key_for_today_that_started_hours_ago_is_accepted(self):
        """Phones stuck by the top-up bug hold today's key, made days ago and
        never stored by the server, whose window started hours ago."""
        bob = self.client(BOB, prekeys=False)
        B = self.dev(bob)
        start = now() - 6 * HOUR
        keys = [make_prekey(B, start + i * DAY_MS) for i in range(8)]
        self.assertTrue(self.stale(bob, B))
        r = upload_prekeys(bob, keys)
        self.assertTrue(r["ok"], r)
        self.assertFalse(self.stale(bob, B))

    def stale(self, c, device_id):
        """True if device_id has no current daily key on the server."""
        return not self.raw_db().execute(
            "SELECT 1 FROM prekeys WHERE device_id = ? AND not_before <= ? AND not_after > ?",
            (device_id, now(), now())).fetchone()

    def test_window_rule_edges(self):
        bob = self.client(BOB, prekeys=False)
        B = self.dev(bob)
        t = now()
        # ended (even just): refused; started 23h ago, not ended: fine
        self.assertEqual(upload_prekeys(bob, [make_prekey(B, t - DAY_MS - 1000)])["error"], "bad_window")
        self.assertEqual(upload_prekeys(bob, [make_prekey(B, t - 9 * DAY_MS)])["error"], "bad_window")
        # starting 9 days out: refused
        self.assertEqual(upload_prekeys(bob, [make_prekey(B, t + 9 * DAY_MS)])["error"], "bad_window")
        self.assertTrue(upload_prekeys(bob, [make_prekey(B, t - 23 * HOUR)])["ok"])
        # refusals are logged with the code and a device id prefix only
        other = self.client(ALICE, prekeys=False)
        A = self.dev(other)
        bad = make_prekey(A, t + 9 * DAY_MS)
        with self.assertLogs("tailgate", level="INFO") as cm:
            upload_prekeys(other, [bad])
        line = "\n".join(cm.output)
        self.assertIn("Daily keys refused (bad_window) for device " + A[:6], line)
        for secret in (bad["x25519_pub"], bad["sig"], bad["prekey_id"], A):
            self.assertNotIn(secret, line)

    def test_reupload_with_changed_fields_is_a_conflict(self):
        bob = self.client(BOB, prekeys=False)
        B = self.dev(bob)
        today = make_prekey(B, now() - 59 * 60_000)
        self.assertTrue(upload_prekeys(bob, [today])["ok"])
        later = now() + 2 * 60 * 60_000
        other = make_prekey(B, now() + DAY_MS)
        with mock.patch.object(appmod, "now_ms", lambda: later):
            for k, v in (("x25519_pub", other["x25519_pub"]), ("sig", other["sig"]),
                         ("not_before", today["not_before"] + 1), ("not_after", today["not_after"] + 1)):
                r = bob.emit("prekeys_upload", {"prekeys": [dict(today, **{k: v})]}, callback=True)
                self.assertEqual(r, {"ok": False, "error": "conflict"}, k)
            # an extra field, or another device claiming the same id
            r = bob.emit("prekeys_upload", {"prekeys": [dict(today, extra=1)]}, callback=True)
            self.assertEqual(r["error"], "conflict")
            alice = self.client(ALICE, prekeys=False)
            r = alice.emit("prekeys_upload", {"prekeys": [dict(today, device_id=self.dev(alice))]}, callback=True)
            self.assertEqual(r["error"], "conflict")
            # unchanged, it's still fine
            self.assertTrue(upload_prekeys(bob, [today])["ok"])

    def test_time_check_lists_this_devices_stored_keys(self):
        bob = self.client(BOB, prekeys=False)
        B = self.dev(bob)
        week = self.week(B)
        self.assertTrue(upload_prekeys(bob, week)["ok"])
        r = bob.emit("prekeys_upload", {"prekeys": [], "device_id": B}, callback=True)
        self.assertEqual(sorted(r["stored"]), sorted(p["prekey_id"] for p in week))
        # expired ones aren't listed
        with mock.patch.object(appmod, "now_ms", lambda: now() + DAY_MS + 60_000):
            r = bob.emit("prekeys_upload", {"prekeys": [], "device_id": B}, callback=True)
            self.assertEqual(len(r["stored"]), 7)
        # nobody learns another person's keys this way; no device named, no list
        mallory = self.client(MALLORY)
        r = mallory.emit("prekeys_upload", {"prekeys": [], "device_id": B}, callback=True)
        self.assertTrue(r["ok"])
        self.assertNotIn("stored", r)
        self.assertNotIn("stored", bob.emit("prekeys_upload", {"prekeys": []}, callback=True))

    def test_removed_device_cant_upload(self):
        alice = self.client(ALICE)
        A = self.dev(alice)
        second = register(alice)
        self.assertTrue(alice.emit("device_remove", {"device_id": second["device_id"]}, callback=True)["ok"])
        self.assertEqual(upload_prekeys(alice, [make_prekey(second["device_id"], now() + DAY_MS)])["error"],
                         "unknown_device")
        self.assertTrue(upload_prekeys(alice, [make_prekey(A, now() + DAY_MS)])["ok"])

    # ---- 2. keys_for: only the current daily key, and the server's time ----

    def test_keys_for_returns_only_the_current_prekey_and_server_time(self):
        alice, bob = self.client(ALICE), self.client(BOB, prekeys=False)
        B = self.dev(bob)
        week = self.week(B)
        self.assertTrue(upload_prekeys(bob, week)["ok"])
        conv = self.conv(alice, BOB)
        r = alice.emit("keys_for", {"conv": conv}, callback=True)
        self.assertLess(abs(r["server_time"] - now()), 5000)
        bob_dev = next(d for d in r["devices"] if d["device_id"] == B)
        self.assertEqual(bob_dev["prekey"], week[0])          # exactly the uploaded current one, signature included
        self.assertNotIn("prekeys", bob_dev)
        # the server picks by ITS time: a day and a bit later, the second one
        later = now() + DAY_MS + HOUR
        with mock.patch.object(appmod, "now_ms", lambda: later):
            r = alice.emit("keys_for", {"conv": conv}, callback=True)
            self.assertEqual(r["server_time"], later)
            self.assertEqual(next(d for d in r["devices"] if d["device_id"] == B)["prekey"]["prekey_id"],
                             week[1]["prekey_id"])
        # groups too
        gid = self.group(alice, bob)
        r = alice.emit("g_keys_for", {"group": gid}, callback=True)
        self.assertLess(abs(r["server_time"] - now()), 5000)
        self.assertEqual(next(d for d in r["devices"] if d["device_id"] == B)["prekey"]["prekey_id"], week[0]["prekey_id"])

    def test_stale_device_has_no_prekey(self):
        alice, bob = self.client(ALICE), self.client(BOB, prekeys=False)
        conv = self.conv(alice, BOB)
        r = alice.emit("keys_for", {"conv": conv}, callback=True)
        self.assertIsNone(next(d for d in r["devices"] if d["device_id"] == self.dev(bob))["prekey"])
        # a week later Alice's own keys have run out too
        with mock.patch.object(appmod, "now_ms", lambda: now() + 2 * DAY_MS):
            r = alice.emit("keys_for", {"conv": conv}, callback=True)
            self.assertTrue(all(d["prekey"] is None for d in r["devices"]))

    # ---- 3. envelopes must name exactly the fresh devices, with their current keys ----

    def test_envelope_prekeys_and_stale_devices(self):
        alice, bob = self.client(ALICE), self.client(BOB)
        A, B = self.dev(alice), self.dev(bob)
        conv = self.conv(alice, BOB)
        self.assertTrue(self.dm_send(alice, conv, [A, B])["ok"])
        # a prekey that isn't the device's current one: an older/other one, or made up
        nxt = make_prekey(B, PREKEYS[B][-1]["not_after"])
        self.assertTrue(upload_prekeys(bob, [nxt])["ok"])
        self.assertEqual(self.dm_send(alice, conv, [A, B], prekeys={B: nxt["prekey_id"]})["error"], "prekeys_changed")
        self.assertEqual(self.dm_send(alice, conv, [A, B], prekeys={B: rand_id()})["error"], "prekeys_changed")
        # a second Bob device that is fresh must be included...
        b2 = register(bob)
        self.assertEqual(self.dm_send(alice, conv, [A, B])["error"], "devices_changed")
        self.assertTrue(self.dm_send(alice, conv, [A, B, b2["device_id"]])["ok"])
        # ...but a stale one must NOT be (it would get nothing it could use)
        b3 = register(bob, prekeys=False)
        self.assertEqual(self.dm_send(alice, conv, [A, B, b2["device_id"], b3["device_id"]])["error"], "devices_changed")
        self.assertTrue(self.dm_send(alice, conv, [A, B, b2["device_id"]])["ok"])
        # once it uploads a current key it's required again
        self.assertTrue(upload_prekeys(bob, [make_prekey(b3["device_id"])])["ok"])
        self.assertEqual(self.dm_send(alice, conv, [A, B, b2["device_id"]])["error"], "devices_changed")
        self.assertTrue(self.dm_send(alice, conv, [A, B, b2["device_id"], b3["device_id"]])["ok"])

    def test_all_devices_stale_still_sends(self):
        alice, bob = self.client(ALICE), self.client(BOB, prekeys=False)
        A, B = self.dev(alice), self.dev(bob)
        conv = self.conv(alice, BOB)
        # Bob's only device is stale: the message goes to Alice's devices only
        self.assertEqual(self.dm_send(alice, conv, [A, B])["error"], "devices_changed")
        self.assertTrue(self.dm_send(alice, conv, [A])["ok"])
        # someone with NO device at all still blocks sending (E1's rule)
        mallory = self.client(MALLORY, device=False)
        c2 = self.conv(alice, MALLORY)
        self.assertEqual(self.dm_send(alice, c2, [A])["error"], "no_keys")
        # in a group: Bob stale, Mallory fresh
        mallory.e2ee_dev = register(mallory)
        gid = self.group(alice, bob, mallory)
        M = self.dev(mallory)
        g = lambda ids: alice.emit("g_send", {"group": gid, "envelope": envelope_v2("group", gid, A, ids, group=True)},
                                   callback=True)
        self.assertEqual(g([A])["error"], "members_changed")          # a fresh member left out
        self.assertEqual(g([A, M, B])["error"], "devices_changed")    # the stale device named
        self.assertTrue(g([A, M])["ok"])

    def test_v1_and_v2_are_refused_for_new_sends(self):
        alice, bob = self.client(ALICE), self.client(BOB)
        A, B = self.dev(alice), self.dev(bob)
        conv = self.conv(alice, BOB)
        gid = self.group(alice, bob)
        self.assertEqual(alice.emit("dm_send", {"conv": conv, "envelope": envelope(conv, A, [A, B], v=1)},
                                    callback=True)["error"], "bad_envelope")
        for scope, chat, grp in (("dm", conv, False), ("group", gid, True)):
            ev, key = ("g_send", "group") if grp else ("dm_send", "conv")
            env = envelope_v2(scope, chat, A, [A, B], group=grp, v=2)
            self.assertEqual(alice.emit(ev, {key: chat, "envelope": env}, callback=True)["error"], "bad_envelope")
        # a v3 envelope whose recipients lack prekey_id is malformed
        env = envelope_v2("dm", conv, A, [A, B])
        for r in env["recipients"]:
            del r["prekey_id"]
        self.assertEqual(alice.emit("dm_send", {"conv": conv, "envelope": env}, callback=True)["error"], "bad_envelope")
        # an aad still saying v2 inside a v3 envelope
        env = envelope_v2("dm", conv, A, [A, B], aad={"v": 2, "scope": "dm", "conv": conv, "sender_device": A,
                                                      "client_id": rand_id(), "ts": now()})
        self.assertEqual(alice.emit("dm_send", {"conv": conv, "envelope": env}, callback=True)["error"], "bad_envelope")
        # votes and reactions too
        mid = self.dm_send(alice, conv, [A, B])["id"]
        env = envelope_v2("react", conv, A, [A, B], target=str(mid), v=2)
        self.assertEqual(alice.emit("dm_react", {"conv": conv, "target": str(mid), "envelope": env}, callback=True)["error"],
                         "bad_envelope")
        env = envelope_v2("react", conv, A, [A, B], target=str(mid))
        self.assertTrue(alice.emit("dm_react", {"conv": conv, "target": str(mid), "envelope": env}, callback=True)["ok"])

    # ---- 4. deleting public daily keys ----

    def test_expired_prekeys_are_swept(self):
        bob = self.client(BOB, prekeys=False)
        B = self.dev(bob)
        self.assertTrue(upload_prekeys(bob, self.week(B))["ok"])
        count = lambda: self.raw_db().execute("SELECT COUNT(*) FROM prekeys WHERE device_id = ?", (B,)).fetchone()[0]
        self.assertEqual(count(), 8)
        sweep = self.app.extensions["tailgate.e2ee"].sweep
        sweep()
        self.assertEqual(count(), 8)
        with mock.patch.object(appmod, "now_ms", lambda: now() + 3 * DAY_MS):
            sweep()
        self.assertEqual(count(), 5)   # the first three windows have ended

    def test_removing_a_device_or_user_deletes_its_prekeys(self):
        alice, bob = self.client(ALICE), self.client(BOB, prekeys=False)
        B = self.dev(bob)
        b2 = register(bob, prekeys=False)
        self.assertTrue(upload_prekeys(bob, self.week(B))["ok"])
        self.assertTrue(upload_prekeys(bob, self.week(b2["device_id"]))["ok"])
        count = lambda d: self.raw_db().execute("SELECT COUNT(*) FROM prekeys WHERE device_id = ?", (d,)).fetchone()[0]
        self.assertTrue(bob.emit("device_remove", {"device_id": b2["device_id"]}, callback=True)["ok"])
        self.assertEqual((count(b2["device_id"]), count(B)), (0, 8))
        admin = self.client(ADMIN, device=False)
        self.assertTrue(admin.emit("admin_remove_user", {"login": BOB}, callback=True)["ok"])
        self.assertEqual(self.raw_db().execute("SELECT COUNT(*) FROM prekeys").fetchone()[0], 1)   # Alice's only
        self.assertEqual(count(self.dev(alice)), 1)

    def test_coming_back_from_stale_tells_partners(self):
        alice, bob = self.client(ALICE), self.client(BOB, prekeys=False)
        conv = self.conv(alice, BOB)
        alice.get_received()
        self.assertTrue(upload_prekeys(bob, [make_prekey(self.dev(bob))])["ok"])
        self.assertIn({"conv": conv}, [e["args"][0] for e in alice.get_received() if e["name"] == "keys_changed"])
        # topping up a device that's already fresh is quiet
        self.assertTrue(upload_prekeys(bob, [make_prekey(self.dev(bob), PREKEYS[self.dev(bob)][-1]["not_after"])])["ok"])
        self.assertFalse([e for e in alice.get_received() if e["name"] == "keys_changed"])


if __name__ == "__main__":
    unittest.main()
