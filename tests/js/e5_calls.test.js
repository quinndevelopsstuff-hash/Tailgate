// Phase E5: signed, encrypted call setup. Round trips for every signal kind,
// the receiving phone's checks (signature, this call, sig_type vs contents,
// device binding, replays), the SDP check and the 4-word call code.
// Run from the repo root:  node --test tests/js/e5_calls.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const E = require("../../tailgate/static/js/e2ee.js");
const { v3Device, keysOf } = require("./v3_helpers.js");

const CONV = "ConvAliceBob0123456789";
const CALL = "CallId0123456789";
const OTHER_CALL = "CallIdOther98765";
const FP1 = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
const FP2 = "10:32:54:76:98:BA:DC:FE:10:32:54:76:98:BA:DC:FE:10:32:54:76:98:BA:DC:FE:10:32:54:76:98:BA:DC:FE";

function sdp({ fingerprints = ["sha-256 " + FP1], media = ["m=audio 9 UDP/TLS/RTP/SAVPF 111"] } = {}) {
  const lines = ["v=0", "o=- 4611731400430051336 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0"];
  for (const m of media) {
    lines.push(m, "c=IN IP4 0.0.0.0", "a=ice-ufrag:abcd", "a=ice-pwd:abcdefghijklmnopqrstuv");
    for (const f of fingerprints) lines.push("a=fingerprint:" + f);
    lines.push("a=setup:actpass", "a=mid:0", "a=sendrecv", "a=rtpmap:111 opus/48000/2");
  }
  return lines.join("\r\n") + "\r\n";
}
const CAND = { candidate: "candidate:1 1 udp 41885439 100.101.102.103 49170 typ relay raddr 0.0.0.0 rport 0", sdpMid: "0", sdpMLineIndex: 0, usernameFragment: "abcd" };
const PLAIN = {
  offer: { kind: "call_sdp", sdp: sdp() },
  answer: { kind: "call_sdp", sdp: sdp({ fingerprints: ["sha-256 " + FP2] }) },
  candidate: { kind: "call_ice", candidate: CAND },
  restart: { kind: "call_restart" },
};

async function people() {
  const alice = await v3Device(), bob = await v3Device(), bob2 = await v3Device(), mallory = await v3Device();
  return { alice, bob, bob2, mallory, all: [alice.rcpt, bob.rcpt, bob2.rcpt] };
}
const send = (from, rcpts, sigType, seq, plain, call = CALL) =>
  E.encryptV3("call", { conv: CONV, call }, from.sender, rcpts, plain || PLAIN[sigType], { sigType, seq });

test("a round trip for each kind of signal", async () => {
  const { alice, bob, all } = await people();
  const st = E.newCallState(CALL, CONV);
  let seq = 0;
  for (const t of ["offer", "candidate", "restart", "candidate"]) {
    const plain = t === "candidate" && seq ? { kind: "call_ice", candidate: null } : PLAIN[t];
    const env = await send(alice, all, t, ++seq, plain);
    const aad = JSON.parse(new TextDecoder().decode(E.b64d(env.aad)));
    assert.deepEqual(Object.keys(aad).sort(), ["call", "client_id", "conv", "scope", "sender_device", "seq", "sig_type", "ts", "v"]);
    assert.equal(aad.scope, "call");
    assert.equal(aad.seq, seq);
    assert.ok(!JSON.stringify(env).includes("candidate:1"), "nothing readable on the outside");
    assert.ok(!JSON.stringify(env).includes("fingerprint"), "nothing readable on the outside");
    const r = await E.openCallSignal(env, st, bob.me, keysOf(alice));
    assert.equal(r.ok, true, t + ": " + r.reason);
    assert.equal(r.sigType, t);
    assert.deepEqual(r.plain, plain);
    assert.equal(r.device, alice.deviceId);
  }
  // and the answer the other way
  const env = await send(bob, all, "answer", 1);
  const r = await E.openCallSignal(env, E.newCallState(CALL, CONV), alice.me, keysOf(bob));
  assert.equal(r.ok, true);
  assert.deepEqual(r.plain, PLAIN.answer);
});

test("a tampered SDP (or aad) fails the signature", async () => {
  const { alice, bob, all } = await people();
  const env = await send(alice, all, "offer", 1);
  const ct = E.b64d(env.ciphertext); ct[10] ^= 1;
  const tampered = Object.assign({}, env, { ciphertext: E.b64e(ct) });
  assert.equal((await E.openCallSignal(tampered, E.newCallState(CALL, CONV), bob.me, keysOf(alice))).reason, "bad_signature");
  const aad = JSON.parse(new TextDecoder().decode(E.b64d(env.aad)));
  aad.sig_type = "answer";
  const tampered2 = Object.assign({}, env, { aad: E.b64e(new TextEncoder().encode(JSON.stringify(aad))) });
  assert.equal((await E.openCallSignal(tampered2, E.newCallState(CALL, CONV), bob.me, keysOf(alice))).reason, "bad_signature");
  // a signature from someone who isn't the other participant
  assert.equal((await E.openCallSignal(env, E.newCallState(CALL, CONV), bob.me, keysOf(bob))).reason, "unknown_sender");
});

test("a signal for another call (or another DM) is dropped", async () => {
  const { alice, bob, all } = await people();
  const env = await send(alice, all, "offer", 1, null, OTHER_CALL);
  assert.equal((await E.openCallSignal(env, E.newCallState(CALL, CONV), bob.me, keysOf(alice))).reason, "wrong_call");
  const env2 = await send(alice, all, "offer", 1);
  assert.equal((await E.openCallSignal(env2, E.newCallState(CALL, "SomeOtherConversation0"), bob.me, keysOf(alice))).reason, "wrong_conversation");
  // a DM message envelope isn't a call signal
  const dm = await E.encryptV3("dm", { conv: CONV }, alice.sender, all, { kind: "text", body: "hi", reply_to: null });
  assert.equal((await E.openCallSignal(dm, E.newCallState(CALL, CONV), bob.me, keysOf(alice))).reason, "wrong_scope");
});

test("a replayed seq is dropped", async () => {
  const { alice, bob, all } = await people();
  const st = E.newCallState(CALL, CONV);
  const e1 = await send(alice, all, "offer", 1), e2 = await send(alice, all, "candidate", 2);
  assert.equal((await E.openCallSignal(e1, st, bob.me, keysOf(alice))).ok, true);
  assert.equal((await E.openCallSignal(e2, st, bob.me, keysOf(alice))).ok, true);
  assert.equal((await E.openCallSignal(e1, st, bob.me, keysOf(alice))).reason, "replay", "the same envelope again");
  assert.equal((await E.openCallSignal(e2, st, bob.me, keysOf(alice))).reason, "replay");
  const e2b = await send(alice, all, "candidate", 2);   // a fresh envelope reusing seq 2
  assert.equal((await E.openCallSignal(e2b, st, bob.me, keysOf(alice))).reason, "replay");
  assert.equal((await E.openCallSignal(await send(alice, all, "candidate", 5), st, bob.me, keysOf(alice))).ok, true, "gaps are fine");
});

test("only the device bound by the first valid signal is heard", async () => {
  const { alice, bob, bob2, all } = await people();
  const st = E.newCallState(CALL, CONV);
  const both = keysOf(bob, bob2);   // both of Bob's devices are his
  assert.equal((await E.openCallSignal(await send(bob, all, "answer", 1), st, alice.me, both)).ok, true);
  assert.equal(st.device, bob.deviceId);
  const fromOther = await send(bob2, all, "candidate", 7);
  assert.equal((await E.openCallSignal(fromOther, st, alice.me, both)).reason, "other_device");
  assert.equal((await E.openCallSignal(await send(bob, all, "candidate", 2), st, alice.me, both)).ok, true);
  // a signal that fails a check doesn't bind anything
  const st2 = E.newCallState(CALL, CONV);
  const bad = await send(bob2, all, "answer", 1, null, OTHER_CALL);
  assert.equal((await E.openCallSignal(bad, st2, alice.me, both)).ok, false);
  assert.equal(st2.device, null);
});

test("a sig_type that doesn't match the contents is refused (sending and receiving)", async () => {
  const { alice, bob, all } = await people();
  await assert.rejects(send(alice, all, "offer", 1, PLAIN.candidate));
  await assert.rejects(send(alice, all, "candidate", 1, PLAIN.offer));
  await assert.rejects(send(alice, all, "restart", 1, PLAIN.offer));
  await assert.rejects(send(alice, all, "bogus", 1, PLAIN.offer));
  await assert.rejects(send(alice, all, "offer", 0));
  // a modified client that skips its own check: an "offer" carrying a
  // candidate. The receiving phone refuses it after the signature passes.
  const sendAs = PLAIN.offer, real = { kind: "call_ice", candidate: null };
  let keysCalls = 0;
  const cur = () => (keysCalls >= 2 ? real : sendAs);
  const sneaky = new Proxy({}, {
    get: (_t, k) => cur()[k],
    ownKeys: () => { keysCalls++; return Reflect.ownKeys(cur()); },
    getOwnPropertyDescriptor: (_t, k) => (k in cur() ? { value: cur()[k], enumerable: true, configurable: true, writable: true } : undefined),
  });
  const env = await send(alice, all, "offer", 1, sneaky);
  const r = await E.openCallSignal(env, E.newCallState(CALL, CONV), bob.me, keysOf(alice));
  assert.equal(r.reason, "wrong_kind");
});

test("strict plaintexts", () => {
  const ok = [PLAIN.offer, PLAIN.candidate, PLAIN.restart, { kind: "call_ice", candidate: null },
    { kind: "call_ice", candidate: { candidate: "", sdpMid: null, sdpMLineIndex: null, usernameFragment: null } }];
  for (const p of ok) assert.equal(E.validatePlain(p, "call"), null, JSON.stringify(p));
  const bad = [{ kind: "call_sdp" }, { kind: "call_sdp", sdp: "" }, { kind: "call_sdp", sdp: "x".repeat(16 * 1024 + 1) },
    { kind: "call_sdp", sdp: "v=0", extra: 1 }, { kind: "call_ice" }, { kind: "call_ice", candidate: "x" },
    { kind: "call_ice", candidate: { candidate: "c" } }, { kind: "call_ice", candidate: Object.assign({}, CAND, { evil: 1 }) },
    { kind: "call_ice", candidate: Object.assign({}, CAND, { sdpMLineIndex: -1 }) },
    { kind: "call_ice", candidate: Object.assign({}, CAND, { candidate: "c".repeat(3000) }) },
    { kind: "call_restart", x: 1 }, { kind: "text", body: "hi", reply_to: null }];
  for (const p of bad) assert.notEqual(E.validatePlain(p, "call"), null, JSON.stringify(p).slice(0, 80));
  assert.deepEqual(E.callCandidate({ candidate: "c", sdpMid: "0", sdpMLineIndex: 0, toJSON() {} }),
    { candidate: "c", sdpMid: "0", sdpMLineIndex: 0, usernameFragment: null });
  assert.equal(E.callCandidate(null), null);
});

test("the SDP must have exactly one SHA-256 fingerprint and audio only", () => {
  assert.deepEqual(E.checkCallSdp(sdp()), { ok: true, fingerprint: FP1 });
  assert.deepEqual(E.checkCallSdp(sdp({ fingerprints: ["sha-256 " + FP1.toLowerCase()] })), { ok: true, fingerprint: FP1 });
  assert.equal(E.checkCallSdp(sdp({ fingerprints: [] })).reason, "no_fingerprint");
  assert.equal(E.checkCallSdp(sdp({ fingerprints: ["sha-256 " + FP1, "sha-256 " + FP2] })).reason, "many_fingerprints");
  assert.equal(E.checkCallSdp(sdp({ fingerprints: ["sha-1 AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01"] })).reason, "fingerprint_algorithm");
  assert.equal(E.checkCallSdp(sdp({ fingerprints: ["sha-256 AB:CD"] })).reason, "fingerprint_algorithm");
  assert.equal(E.checkCallSdp(sdp({ media: ["m=video 9 UDP/TLS/RTP/SAVPF 96"] })).reason, "media");
  assert.equal(E.checkCallSdp(sdp({ media: ["m=audio 9 UDP/TLS/RTP/SAVPF 111", "m=video 9 UDP/TLS/RTP/SAVPF 96"] })).ok, false);
  assert.equal(E.checkCallSdp(sdp({ media: ["m=application 9 UDP/DTLS/SCTP webrtc-datachannel"] })).reason, "media");
  assert.equal(E.checkCallSdp(sdp({ media: [] })).ok, false);
  assert.equal(E.checkCallSdp("").ok, false);
});

test("call-code words: same pair in any order, different when a fingerprint changes", async () => {
  assert.equal(E.CALL_WORDS.length, 256);
  assert.equal(new Set(E.CALL_WORDS).size, 256);
  const a = await E.callCode(FP1, FP2), b = await E.callCode(FP2, FP1);
  assert.equal(a.length, 4);
  assert.deepEqual(a, b);
  assert.ok(a.every((w) => E.CALL_WORDS.includes(w)));
  assert.deepEqual(await E.callCode(FP1.toLowerCase(), FP2.replace(/:/g, "")), a, "case and colons don't matter");
  const FP3 = FP2.slice(0, -2) + "FF";
  assert.notDeepEqual(await E.callCode(FP1, FP3), a);
  assert.notDeepEqual(await E.callCode(FP3, FP2), a);
  await assert.rejects(E.callCode(FP1, "sha-1"));
  assert.equal(E.normFingerprint("ab".repeat(32)), "AB:".repeat(31) + "AB");
  assert.equal(E.normFingerprint("xyz"), null);
});
