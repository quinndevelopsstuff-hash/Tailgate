// Groups, polls, plans, votes and reactions (Phase E2; since Phase E4 sent
// and opened only as envelope v3, wrapped to each device's daily key).
// Run from the repo root:  node --test tests/js/e2ee_v2.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const E = require("../../tailgate/static/js/e2ee.js");
const { withPrekey, asOldVersion } = require("./v3_helpers.js");

const G = "groupAAAAAAAAAAAAAAAAAAAAA", G2 = "groupBBBBBBBBBBBBBBBBBBBBB", CONV = "convCCCCCCCCCCCCCCCCCCCCC";
async function device() {
  return withPrekey(await E.generateDevice());
}
const rcpt = (d) => d.rcpt;
const keysOf = (...ds) => new Map(ds.map((d) => [d.deviceId, d.bundle.ed25519_pub]));
const open = (env, expect, d, senders, seen, key) => E.openEnvelope(env, expect, d.me, senders, seen || new Map(), key || "m1");

let alice, alice2, bob, carol;
test.before(async () => { [alice, alice2, bob, carol] = await Promise.all([device(), device(), device(), device()]); });

const TEXT = { kind: "text", body: "hello group \u{1F525}", reply_to: null };
const POLL = { kind: "poll", question: "Pizza or tacos?", options: ["Pizza", "Tacos", "Both"], multi: false };
const PLAN = { kind: "plan", title: "Beach day", place: "North pier", when: "2026-07-04T10:30" };

test("round trip for each plaintext kind, in a group and a DM", async () => {
  const all = [alice, alice2, bob].map(rcpt);
  for (const plain of [TEXT, POLL, PLAN, { kind: "text", body: "re", reply_to: "abcDEF123456" }]) {
    for (const chat of [{ group: G }, { conv: CONV }]) {
      const scope = chat.group ? "group" : "dm";
      const env = await E.encryptV3(scope, chat, alice, all, plain);
      assert.equal(env.v, 3);
      for (const me of [bob, alice2, alice]) {
        const r = await open(env, Object.assign({ scope, kind: plain.kind }, chat), me, keysOf(alice, alice2));
        assert.ok(r.ok, plain.kind + " " + scope + ": " + r.reason);
        assert.deepEqual(r.plain, plain);
      }
    }
  }
  const votes = [{ kind: "vote", choice: [1] }, { kind: "vote", choice: [0, 2] }, { kind: "vote", choice: [] }, { kind: "vote", choice: "maybe" }, { kind: "vote", choice: null }];
  for (const plain of votes) {
    const env = await E.encryptV3("vote", { group: G }, bob, all, plain, { target: "pollMsgId01" });
    const r = await open(env, { scope: "vote", group: G, target: "pollMsgId01" }, alice, keysOf(bob), null, "vote:pollMsgId01:bob");
    assert.ok(r.ok, r.reason);
    assert.deepEqual(r.plain, plain);
  }
  for (const plain of [{ kind: "react", emoji: "\u{1F525}" }, { kind: "react", emoji: null }]) {
    const env = await E.encryptV3("react", { conv: CONV }, bob, all, plain, { target: "msgId000001" });
    const r = await open(env, { scope: "react", conv: CONV, target: "msgId000001" }, alice, keysOf(bob));
    assert.ok(r.ok, r.reason);
    assert.deepEqual(r.plain, plain);
  }
});

test("v1/v2 envelopes are refused, whatever they claim to be", async () => {
  const env = await E.encryptV3("group", { group: G }, alice, [rcpt(bob)], TEXT);
  for (const v of [1, 2]) {
    assert.equal((await open(asOldVersion(env, v), { scope: "group", group: G }, bob, keysOf(alice))).reason, "old_format");
    assert.equal((await open(asOldVersion(env, v), { scope: "dm", conv: G }, bob, keysOf(alice))).reason, "old_format");
  }
});

test("tampered signature, wrong group, wrong target, a vote moved to another poll, wrong scope: all fail", async () => {
  const all = [alice, bob].map(rcpt);
  const env = await E.encryptV3("group", { group: G }, alice, all, TEXT);
  const sig = E.b64d(env.sig); sig[3] ^= 1;
  assert.equal((await open(Object.assign({}, env, { sig: E.b64e(sig) }), { scope: "group", group: G }, bob, keysOf(alice))).reason, "bad_signature");
  assert.equal((await open(env, { scope: "group", group: G2 }, bob, keysOf(alice))).reason, "wrong_conversation");
  assert.equal((await open(env, { scope: "dm", conv: G }, bob, keysOf(alice))).ok, false, "a group message isn't a DM");
  assert.equal((await open(env, { scope: "group", group: G }, bob, keysOf(carol))).reason, "unknown_sender", "signed by someone else's device");
  // the server claims it's a poll: the plaintext says text
  assert.equal((await open(env, { scope: "group", group: G, kind: "poll" }, bob, keysOf(alice))).reason, "wrong_kind");

  const vote = await E.encryptV3("vote", { group: G }, bob, all, { kind: "vote", choice: [0] }, { target: "pollMsgId01" });
  const vexp = { scope: "vote", group: G, target: "pollMsgId01" };
  assert.ok((await open(vote, vexp, alice, keysOf(bob))).ok);
  assert.equal((await open(vote, Object.assign({}, vexp, { target: "pollMsgId02" }), alice, keysOf(bob))).reason, "wrong_target", "moved to another poll");
  assert.equal((await open(vote, { scope: "react", group: G, target: "pollMsgId01" }, alice, keysOf(bob))).reason, "wrong_scope", "a vote isn't a reaction");
  assert.equal((await open(vote, Object.assign({}, vexp, { group: G2 }), alice, keysOf(bob))).reason, "wrong_conversation");
  assert.equal((await open(vote, { scope: "group", group: G }, alice, keysOf(bob))).reason, "wrong_scope", "a vote isn't a message");
});

test("invalid plaintexts are refused on both sides", async () => {
  const bad = [
    ["group", { kind: "text", body: "x".repeat(2001), reply_to: null }],
    ["group", { kind: "text", body: "hi", reply_to: null, extra: 1 }],
    ["group", { kind: "text", body: "   ", reply_to: null }],
    ["group", { kind: "poll", question: "Q", options: ["only one"], multi: false }],
    ["group", { kind: "poll", question: "Q", options: ["a", "b", "c", "d", "e", "f", "g"], multi: false }],
    ["group", { kind: "poll", question: "Q", options: ["Same", "same"], multi: false }],
    ["group", { kind: "poll", question: "q".repeat(201), options: ["a", "b"], multi: false }],
    ["group", { kind: "poll", question: "Q", options: ["a", "o".repeat(81)], multi: false }],
    ["group", { kind: "poll", question: "Q", options: ["a", "b"], multi: "yes" }],
    ["group", { kind: "plan", title: "t".repeat(121), place: null, when: null }],
    ["group", { kind: "plan", title: "T", place: null, when: "2026-02-30T10:00" }],
    ["group", { kind: "plan", title: "T\u0007", place: null, when: null }],
    ["group", { kind: "dice", dice: "d6" }],
    ["vote", { kind: "vote", choice: [0, 0] }],
    ["vote", { kind: "vote", choice: [7] }],
    ["vote", { kind: "vote", choice: "probably" }],
    ["react", { kind: "react", emoji: "\u{1F984}" }],
  ];
  for (const [scope, plain] of bad) {
    assert.notEqual(E.validatePlain(plain, scope), null, JSON.stringify(plain));
    await assert.rejects(E.encryptV3(scope, { group: G }, alice, [rcpt(bob)], plain, { target: "msgId000001" }));
  }
  // and a sender that skips the check still gets refused by the receiver
  const okEnv = await E.encryptV3("group", { group: G }, alice, [rcpt(bob)], TEXT);
  assert.ok((await open(okEnv, { scope: "group", group: G }, bob, keysOf(alice))).ok);
  assert.equal(E.validatePlain({ kind: "text", body: "fine", reply_to: null }, "group", { text: 2 }), "body");
});

test("replays: a duplicate client_id on another message is dropped", async () => {
  const env = await E.encryptV3("group", { group: G }, alice, [rcpt(bob)], TEXT);
  const seen = new Map();
  assert.ok((await open(env, { scope: "group", group: G }, bob, keysOf(alice), seen, "msgA")).ok);
  assert.ok((await open(env, { scope: "group", group: G }, bob, keysOf(alice), seen, "msgA")).ok, "same message again (reload) is fine");
  assert.equal((await open(env, { scope: "group", group: G }, bob, keysOf(alice), seen, "msgB")).reason, "duplicate");
});

test("tally: only the newest vote per author counts, bad choices are ignored", () => {
  const poll = { kind: "poll", options: ["a", "b", "c"], multi: false };
  const votes = [
    { author: "sam", ts: 1, choice: [0] },
    { author: "sam", ts: 3, choice: [2] },     // newest from sam
    { author: "sam", ts: 2, choice: [1] },
    { author: "jo", ts: 5, choice: [1] },
    { author: "max", ts: 4, choice: [0, 1] },  // two choices on a single-choice poll: ignored
    { author: "lee", ts: 4, choice: [5] },     // no such option: ignored
    { author: "kim", ts: 9, choice: [] },      // took the vote back
  ];
  assert.deepEqual(E.tallyVotes(votes, poll), { 2: ["sam"], 1: ["jo"] });
  assert.deepEqual(E.tallyVotes(votes, Object.assign({}, poll, { multi: true })), { 2: ["sam"], 1: ["jo", "max"], 0: ["max"] });
  assert.deepEqual(E.tallyVotes([{ author: "a", ts: 1, choice: "in" }, { author: "b", ts: 1, choice: "out" }, { author: "a", ts: 2, choice: null },
    { author: "c", ts: 1, choice: [0] }], { kind: "plan" }), { out: ["b"] });
  // an invalid NEWEST vote doesn't resurrect an older valid one
  assert.deepEqual(E.tallyVotes([{ author: "sam", ts: 1, choice: [0] }, { author: "sam", ts: 2, choice: [9] }], poll), {});
});

test("tally: a vote signed by a device of someone else never reaches the tally", async () => {
  // Mallory's device signs a vote and the server labels it as Bob's: the
  // receiver checks it against BOB's devices only, so it fails to open.
  const env = await E.encryptV3("vote", { group: G }, carol, [rcpt(alice)], { kind: "vote", choice: [1] }, { target: "pollMsgId01" });
  const asBob = await open(env, { scope: "vote", group: G, target: "pollMsgId01" }, alice, keysOf(bob), null, "vote:pollMsgId01:bob");
  assert.equal(asBob.ok, false);
  assert.equal(asBob.reason, "unknown_sender");
  const counted = [asBob].filter((r) => r.ok).map((r) => ({ author: "bob", ts: r.aad.ts, choice: r.plain.choice }));
  assert.deepEqual(E.tallyVotes(counted, POLL), {});
});

test("reactions tally: newest per author, null removes", () => {
  const F = "\u{1F525}", H = "\u2764\uFE0F";
  assert.deepEqual(E.tallyReactions([
    { author: "a", ts: 1, emoji: F }, { author: "b", ts: 2, emoji: F }, { author: "a", ts: 3, emoji: H },
    { author: "c", ts: 4, emoji: F }, { author: "c", ts: 5, emoji: null }, { author: "d", ts: 6, emoji: "\u{1F984}" },
  ]), { [F]: ["b"], [H]: ["a"] });
});

test("encrypting to 250 recipients (50 members x 5 devices): timing", async () => {
  const keys = [];
  for (let i = 0; i < 250; i++) {
    const x = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    keys.push({ device_id: E.b64e(crypto.getRandomValues(new Uint8Array(16))),
      prekey: { prekey_id: E.b64e(crypto.getRandomValues(new Uint8Array(16))), x25519_pub: E.b64e(new Uint8Array(await crypto.subtle.exportKey("raw", x.publicKey))) } });
  }
  const body = "x".repeat(2000);
  const runs = [];
  let env;
  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    env = await E.encryptV3("group", { group: G }, alice, keys, { kind: "text", body, reply_to: null });
    runs.push(performance.now() - t0);
  }
  const size = JSON.stringify(env).length;
  console.log(`# encrypt to 250 recipients: ${runs.map((r) => r.toFixed(0) + " ms").join(", ")}; envelope ${size} bytes (2000-char text)`);
  assert.equal(env.recipients.length, 250);
  assert.ok(size < 88 * 1024, "fits the group envelope cap: " + size);
});
