// Orbit end-to-end encrypted chats, shared by DMs (dms.js) and groups
// (groups.js). Phases E2 and E3.
//
// Everything a person types goes out as an envelope (static/js/e2ee.js):
// text, polls, plans, votes and reactions; since E3 attachments too (the
// envelope carries the attachment's key, the bytes are encrypted and
// uploaded by attach.js). The server stores and forwards
// envelopes it can't read. This file turns server messages into what the
// chat view shows (decrypting and checking them first), tallies votes and
// reactions from their decrypted envelopes, sends with one automatic retry
// when someone's devices or the member list changed, tags bubbles (lock,
// "rolled by the server", "not encrypted yet", "sending…"), decides whether
// the "end-to-end encrypted" label may be shown, keeps the per-person key
// change notices (keywatch.js) and opens the safety-code sheet.
// Since Phase E3.5 everything new is sent as envelope v3, wrapped to each
// device's current daily key (picked by the SERVER's time); a device with
// no usable daily key is stale and is left out (never wrapped to its
// permanent key). A message whose daily key this device has already
// deleted says so: that's forward secrecy working, not an error.
// User text only ever reaches the page through textContent.
(() => {
  "use strict";
  const T = window.Tailgate;
  const E = window.OrbitE2EE;
  const KW = window.OrbitKeyWatch;
  const D = T && T.e2ee;
  if (!T || !E || !KW || !D) return;
  const { socket, el, state } = T;
  const $ = (id) => document.getElementById(id);

  const UNDECRYPTABLE = "Couldn't decrypt this message";
  const EXPIRED_KEY = "This message can't be decrypted on this device any more";
  const RETRY = new Set(["devices_changed", "members_changed", "unknown_device", "no_keys", "prekeys_changed"]);
  const KEYS_FRESH_MS = 60 * 1000;
  // its daily key is gone (forward secrecy), or it's an E1/E2 envelope this
  // phone no longer opens (Phase E4): not an error, just past its time
  const pastItsTime = (reason) => reason === "prekey_deleted" || reason === "old_format";   // a stale device in keys older than this: refetch before sending
  const me = () => (state.me ? state.me.uid : null);
  const activeB = (list) => (list || []).filter((b) => !b.removed);
  const limits = () => ({
    text: state.maxLength || E.LIMITS.text,
    reactions: state.reactionSet && state.reactionSet.length ? state.reactionSet : E.LIMITS.reactions,
  });
  const store = {
    get: (k) => { try { return localStorage.getItem(k); } catch (_e) { return null; } },
    set: (k, val) => { try { localStorage.setItem(k, val); } catch (_e) { /* private mode */ } },
    del: (k) => { try { localStorage.removeItem(k); } catch (_e) { /* ignore */ } },
  };
  const ack = (ev, data, ms) => new Promise((resolve) => {
    socket.timeout(ms || 8000).emit(ev, data, (err, res) => resolve(err ? { ok: false, error: "network" } : res));
  });

  // ---------- keys ----------
  // ctx: { scope: "dm" | "group", id, other (DMs: the other person's uid) }
  // -> { id, members: [uid], byUid: Map uid -> [bundle] } | null
  async function keysOf(ctx) {
    await D.whenSettled();
    if (!D.ready()) return null;
    if (ctx.scope === "dm") {
      const ks = await D.keysFor(ctx.id);
      if (!ks) return null;
      const byUid = new Map();
      for (const b of ks.me.concat(ks.other)) {
        if (!byUid.has(b.uid)) byUid.set(b.uid, []);
        byUid.get(b.uid).push(b);
      }
      return { id: ctx.id, members: [me()].concat(ctx.other ? [ctx.other] : []), byUid, fetchedAt: ks.fetchedAt };
    }
    const ks = await D.keysForGroup(ctx.id);
    return ks ? { id: ctx.id, members: ks.members, byUid: ks.byUid, fetchedAt: ks.fetchedAt } : null;
  }
  const invalidate = (ctx) => D.invalidate(ctx.scope === "dm" ? ctx.id : "g:" + ctx.id);
  const missingKeys = (keys) => keys.members.filter((u) => !activeB(keys.byUid.get(u)).length);
  // Every active device of every member, each with its current daily key
  // checked against its identity key and the server's time ->
  // { recipients, stale: [bundle] }
  async function recipientsOf(keys) {
    const all = [];
    for (const u of keys.members) all.push(...activeB(keys.byUid.get(u)));
    return E.recipientsV3(all, D.serverNow());
  }
  // People (not me) who have devices, but none with a current daily key:
  // they won't get new messages until they open Orbit again. (Their keys
  // were checked against their identity keys when fetched.)
  function staleUsers(keys) {
    if (!keys) return [];
    const now = D.serverNow();
    return keys.members.filter((u) => {
      if (u === me()) return false;
      const act = activeB(keys.byUid.get(u));
      return act.length && !act.some((b) => b.prekey && b.prekey.not_before <= now && now < b.prekey.not_after);
    });
  }
  // verify against the devices of THAT author only (removed ones included:
  // older messages were signed by them)
  function senderKeys(keys, uid) {
    const m = new Map();
    for (const b of (keys && keys.byUid.get(uid)) || []) m.set(b.device_id, b.ed25519_pub);
    return m;
  }

  // ---------- one chat module's decrypt/send state ----------
  // o: { scope: "dm" | "group", view, key: "conv" | "group",
  //      events: { send, post, vote, react } }
  function createChat(o) {
    const results = new Map();   // "<chat>:<msg>" -> display message (decrypt once)
    const seen = new Map();      // chat -> Map client_id -> seen key (replays)
    const extras = new Map();    // "<chat>:<msg>" -> { vote: Map, react: Map } (aad -> record)
    const opened = new Map();    // envelope aad -> decrypted vote/reaction record (or null)
    const seenFor = (id) => { if (!seen.has(id)) seen.set(id, new Map()); return seen.get(id); };
    const where = (ctx) => (ctx.scope === "group" ? { group: ctx.id } : { conv: ctx.id });

    // One queue for everything that decrypts, so things reach the view in
    // the order the server sent them even though decryption is async.
    let chain = Promise.resolve();
    const enqueue = (fn) => { const p = chain.then(fn); chain = p.catch(() => {}); return p; };

    async function openMessage(ctx, m, keys) {
      const k = ctx.id + ":" + m.id;
      const meta = m.data || {};
      if (results.has(k)) {
        const c = results.get(k);
        return Object.assign({}, c, { expires_at: m.expires_at, name: m.name, opened: m.opened,
          data: c.kind === "poll" ? Object.assign({}, c.data, { closed: !!meta.closed }) : c.data });
      }
      const type = meta.type || "text";   // E1 DM text carries no type
      const fail = (reason) => Object.assign({}, m, { kind: "text", body: pastItsTime(reason) ? EXPIRED_KEY : UNDECRYPTABLE,
        reply_to: null, reply: null,
        data: meta.fuse ? { fuse: meta.fuse } : null, undecryptable: reason });
      if (!D.ready()) return fail("no_device");   // not cached: retried once keys are ready
      let out = null;
      for (let attempt = 0; attempt < 2 && !out; attempt++) {
        const ks = (attempt === 0 && keys) || await keysOf(ctx);
        if (!ks) return fail("no_keys");
        const expect = Object.assign({ scope: ctx.scope, kind: type, limits: limits() }, where(ctx));
        const r = await E.openEnvelope(m.envelope, expect, D.device, senderKeys(ks, m.author), seenFor(ctx.id), m.id);
        if (r.ok) {
          const p = r.plain, base = { reply: null, e2ee: true, enc_type: p.kind };
          if (p.kind === "text") {
            out = Object.assign({}, m, base, { kind: "text", body: p.body, reply_to: p.reply_to,
              data: meta.fuse ? { fuse: meta.fuse } : null });
          } else if (p.kind === "poll") {
            out = Object.assign({}, m, base, { kind: "poll", body: p.question, reply_to: null,
              data: { question: p.question, options: p.options, multi: p.multi, closed: !!meta.closed } });
          } else if (p.kind === "attachment") {
            // the server's record of it (id, kind, ciphertext size, chunks)
            // must match what the sender signed, else it isn't shown
            if (meta.att !== p.att_id || meta.kind !== p.type || meta.chunks !== p.chunks
                || meta.size !== E.ciphertextSize(p.size)) {
              out = fail("attachment_mismatch");
            } else {
              out = Object.assign({}, m, base, { kind: p.type, body: "", reply_to: p.reply_to,
                data: { att: p.att_id, w: p.width, h: p.height, name: p.name, size: p.size, mime: p.mime,
                  duration_ms: p.duration_ms, thumb: p.thumb,
                  secret: { att_id: p.att_id, key: p.key, nonce: p.nonce, chunks: p.chunks, size: p.size,
                    ct_size: meta.size, mime: p.mime, type: p.type, name: p.name } } });
            }
          } else {
            out = Object.assign({}, m, base, { kind: "plan", body: p.title, reply_to: null,
              data: { title: p.title, place: p.place, when: p.when } });
          }
        } else if (r.reason === "unknown_sender" && attempt === 0) {
          invalidate(ctx);   // maybe a device added since we fetched keys
        } else {
          out = fail(r.reason);
        }
      }
      if (!out) out = fail("unknown_sender");
      delete out.envelope;
      delete out.sealed_votes;
      delete out.sealed_reactions;
      results.set(k, out);
      return Object.assign({}, out);
    }

    // A vote or reaction envelope -> {author, ts, choice | emoji} or null.
    async function openExtra(ctx, target, kind, author, env, keys) {
      const aadKey = env && typeof env.aad === "string" ? kind + ":" + env.aad : null;
      if (!aadKey) return null;
      if (opened.has(aadKey)) return opened.get(aadKey);
      let rec = null, retry = true;
      for (let ks = keys; ks;) {
        const expect = Object.assign({ scope: kind, target, limits: limits() }, where(ctx));
        const r = await E.openEnvelope(env, expect, D.device, senderKeys(ks, author), seenFor(ctx.id),
          kind + ":" + target + ":" + author);
        if (r.ok) {
          rec = kind === "vote" ? { author, ts: r.aad.ts, choice: r.plain.choice } : { author, ts: r.aad.ts, emoji: r.plain.emoji };
          break;
        }
        if (r.reason !== "unknown_sender" || !retry) break;
        retry = false;
        invalidate(ctx);
        ks = await keysOf(ctx);
      }
      if (rec || !retry) opened.set(aadKey, rec);
      return rec;
    }

    async function addSealed(ctx, id, kind, author, env, keys) {
      if (!D.ready() || !keys) return;
      const rec = await openExtra(ctx, id, kind, author, env, keys);
      if (!rec) return;   // didn't verify: never counted
      const k = ctx.id + ":" + id;
      if (!extras.has(k)) extras.set(k, { vote: new Map(), react: new Map() });
      extras.get(k)[kind].set(env.aad, rec);
    }

    // votes and reactions as the view renders them, from verified envelopes
    function tallies(ctx, d) {
      const x = extras.get(ctx.id + ":" + d.id);
      const votes = x ? [...x.vote.values()] : [], reacts = x ? [...x.react.values()] : [];
      const out = { reactions: E.tallyReactions(reacts, limits().reactions), votes: {} };
      if (d.e2ee && d.kind === "poll") out.votes = E.tallyVotes(votes, { kind: "poll", options: d.data.options, multi: d.data.multi });
      else if (d.e2ee && d.kind === "plan") out.votes = E.tallyVotes(votes, { kind: "plan" });
      return out;
    }
    function newestMine(ctx, id, kind) {
      const x = extras.get(ctx.id + ":" + id);
      let best = null;
      if (x) for (const r of x[kind].values()) if (r.author === me() && (!best || r.ts > best.ts)) best = r;
      return best;
    }

    // The displayable form of a server message.
    async function prepare(ctx, m, keys) {
      let out;
      if (m.kind === "enc") out = await openMessage(ctx, m, keys);
      else {
        out = Object.assign({}, m);
        delete out.sealed_votes;
        delete out.sealed_reactions;
        if (m.kind === "dice") out.server_made = true;           // rolled by the server: nothing anyone typed
        else if (m.kind !== "system") out.not_encrypted = true;  // photos, files, voice, doodles: until E3
      }
      if (m.kind !== "system" && keys !== undefined) {
        const ks = keys || null;
        for (const s of m.sealed_votes || []) await addSealed(ctx, m.id, "vote", s.author, s.envelope, ks);
        for (const s of m.sealed_reactions || []) await addSealed(ctx, m.id, "react", s.author, s.envelope, ks);
      }
      Object.assign(out, tallies(ctx, out));
      return out;
    }

    // A live vote/reaction: decrypt, re-tally, update the bubble.
    function onExtra(ctx, p) {
      return enqueue(async () => {
        const keys = await keysOf(ctx);
        await addSealed(ctx, p.id, p.kind, p.author, p.envelope, keys);
        const e = o.view.msgs.get(String(p.id));
        if (!e) return;
        const t = tallies(ctx, e.data);
        if (p.kind === "vote") o.view.setVotes(p.id, t.votes);
        else o.view.setReactions(p.id, t.reactions);
      });
    }

    // ---- sending ----
    async function seal(ctx, scope, plain, target, emit) {
      await D.whenSettled();
      if (!D.ready()) return { ok: false, error: D.status === "too_many" ? "too_many_devices" : "no_device" };
      for (let attempt = 0; attempt < 2; attempt++) {
        const keys = await keysOf(ctx);
        if (!keys) return { ok: false, error: "encrypt_failed" };
        const missing = missingKeys(keys);
        if (missing.length && attempt === 0) { invalidate(ctx); continue; }
        if (missing.length) return { ok: false, error: "no_keys", missing };   // no plaintext fallback, ever
        const { recipients, stale } = await recipientsOf(keys);
        // a device without a usable daily key in keys fetched a while ago:
        // it may have come back (or a key rotated) since; look again once
        if (stale.length && attempt === 0 && !(Date.now() - (keys.fetchedAt || 0) < KEYS_FRESH_MS)) { invalidate(ctx); continue; }
        if (!recipients.length) return { ok: false, error: "no_device" };
        let envelope;
        try {
          envelope = await E.encryptV3(scope, where(ctx), D.device, recipients, plain, { target, limits: limits() });
        } catch (e) {
          return { ok: false, error: String(e && e.message).startsWith("invalid") ? "invalid" : "encrypt_failed" };
        }
        const res = await emit(envelope);
        if (res.ok || attempt === 1 || !RETRY.has(res.error)) return res;
        invalidate(ctx);   // someone's devices or the member list changed: refetch and try once more
      }
      return { ok: false, error: "devices_changed" };
    }

    // A "sending…" bubble while a slow send (big group, slow phone) runs.
    let pendingN = 0;
    function showPending(body) {
      const id = "pending." + (++pendingN);   // never a server id: nothing is ever sent about it
      const t = T.now();
      o.view.add({ id, author: me(), name: (state.me && state.me.name) || "You", kind: "text", body, reply_to: null,
        reply: null, data: null, created_at: t, expires_at: t + 60 * 60 * 1000, pending: true, reactions: {}, votes: {} },
      { forceScroll: true });
      return id;
    }

    async function sendText(ctx, payload) {
      const plain = { kind: "text", body: payload.body, reply_to: payload.reply_to != null ? String(payload.reply_to) : null };
      let pending = null;
      const timer = setTimeout(() => { pending = showPending(payload.body); }, 250);
      try {
        return await seal(ctx, ctx.scope, plain, undefined, (envelope) => {
          const data = { [o.key]: ctx.id, envelope };
          if (payload.fuse) data.fuse = payload.fuse;
          return ack(o.events.send, data);
        });
      } finally {
        clearTimeout(timer);
        if (pending) o.view.remove([pending], false);
      }
    }

    // An attachment already uploaded as ciphertext (attach.js): the envelope
    // carries its key and details and names the upload; the server attaches
    // it to this message. fields: attach.prepare's; up: { att, secret }.
    function sendAttachment(ctx, fields, size, up) {
      const plain = { kind: "attachment", type: fields.type, att_id: up.att, key: up.secret.key, nonce: up.secret.nonce,
        chunks: E.chunkCount(size), size, mime: fields.mime, name: fields.name, width: fields.width,
        height: fields.height, duration_ms: fields.duration_ms, thumb: fields.thumb, reply_to: null };
      return seal(ctx, ctx.scope, plain, undefined,
        (envelope) => ack(o.events.send, { [o.key]: ctx.id, envelope, att: up.att }, 15000));
    }

    // Before uploading an attachment: can this chat receive encrypted
    // messages right now? (The send checks again; this just avoids
    // uploading for nothing.) -> null or an error code.
    async function sendable(ctx) {
      await D.whenSettled();
      if (!D.ready()) return D.status === "too_many" ? "too_many_devices" : "no_device";
      let keys = await keysOf(ctx);
      if (keys && missingKeys(keys).length) { invalidate(ctx); keys = await keysOf(ctx); }
      if (!keys) return "encrypt_failed";
      return missingKeys(keys).length ? "no_keys" : null;
    }

    function post(ctx, payload) {
      if (payload.type === "dice") return ack(o.events.post, Object.assign({ [o.key]: ctx.id }, payload));   // server-made
      let plain;
      if (payload.type === "poll") {
        plain = { kind: "poll", question: E.oneLine(payload.question), options: (payload.options || []).map(E.oneLine),
          multi: !!payload.multi };
      } else if (payload.type === "plan") {
        plain = { kind: "plan", title: E.oneLine(payload.title), place: E.oneLine(payload.place) || null,
          when: payload.when || null };
      } else {
        return Promise.resolve({ ok: false, error: "bad_request" });
      }
      return seal(ctx, ctx.scope, plain, undefined,
        (envelope) => ack(o.events.post, { [o.key]: ctx.id, type: payload.type, envelope }));
    }

    // The view passes one tapped option (poll index or "in"/"maybe"/"out");
    // the new full choice is worked out from this person's current vote.
    function vote(ctx, id, tapped) {
      const e = o.view.msgs.get(String(id));
      if (!e || !e.data.e2ee) return Promise.resolve({ ok: false, error: "not_votable" });
      const d = e.data, cur = newestMine(ctx, id, "vote");
      let choice;
      if (d.kind === "plan") {
        choice = cur && cur.choice === tapped ? null : tapped;
      } else {
        const now = cur && Array.isArray(cur.choice) ? cur.choice.filter((i) => i < d.data.options.length) : [];
        if (d.data.multi) choice = now.includes(tapped) ? now.filter((i) => i !== tapped) : now.concat([tapped]).sort((a, b) => a - b);
        else choice = now.length === 1 && now[0] === tapped ? [] : [tapped];
      }
      return seal(ctx, "vote", { kind: "vote", choice }, String(id),
        (envelope) => ack(o.events.vote, { [o.key]: ctx.id, target: String(id), envelope }, 6000));
    }

    function react(ctx, id, emoji) {
      const cur = newestMine(ctx, id, "react");
      const next = cur && cur.emoji === emoji ? null : emoji;   // one reaction per person; tap again to remove
      return seal(ctx, "react", { kind: "react", emoji: next }, String(id),
        (envelope) => ack(o.events.react, { [o.key]: ctx.id, target: String(id), envelope }, 6000));
    }

    function forget(ctx, ids) {
      for (const id of ids) { results.delete(ctx.id + ":" + id); extras.delete(ctx.id + ":" + id); }
    }
    const cached = (ctx, id) => results.get(ctx.id + ":" + id) || null;

    return { prepare, onExtra, enqueue, sendText, sendAttachment, sendable, post, vote, react, forget, cached, keysOf };
  }

  // ---------- bubble tags ----------
  const NS = "http://www.w3.org/2000/svg";
  function lockIcon(size) {
    // drawn here, nothing loaded from outside
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("width", String(size)); svg.setAttribute("height", String(size));
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", "lock-ico");
    const body = document.createElementNS(NS, "rect");
    for (const [k, val] of [["x", "5"], ["y", "10.5"], ["width", "14"], ["height", "10"], ["rx", "2.6"], ["fill", "currentColor"]]) body.setAttribute(k, val);
    const shackle = document.createElementNS(NS, "path");
    for (const [k, val] of [["d", "M8.2 10.5V8a3.8 3.8 0 0 1 7.6 0v2.5"], ["fill", "none"], ["stroke", "currentColor"], ["stroke-width", "2.2"], ["stroke-linecap", "round"]]) shackle.setAttribute(k, val);
    svg.append(body, shackle);
    return svg;
  }
  function decorate(e) {
    if (e.system) return;
    const d = e.data;
    for (const old of e.bubble.querySelectorAll(":scope > .e2ee-mark")) old.remove();
    e.li.classList.toggle("undecryptable", !!d.undecryptable);
    e.li.classList.toggle("pending", !!d.pending);
    if (d.pending) {
      e.bubble.appendChild(el("span", "e2ee-mark e2ee-plain", "sending\u2026"));
    } else if (d.e2ee) {
      const mark = el("span", "e2ee-mark e2ee-lock");
      mark.title = "End-to-end encrypted";
      mark.setAttribute("aria-label", "End-to-end encrypted");
      mark.appendChild(lockIcon(11));
      e.bubble.appendChild(mark);
    } else if (d.server_made) {
      e.bubble.appendChild(el("span", "e2ee-mark e2ee-server", "rolled by the server"));
    } else if (d.not_encrypted) {
      e.bubble.appendChild(el("span", "e2ee-mark e2ee-plain", "not encrypted yet"));
    }
  }

  // ---------- the label ----------
  // Active only when ALL of: this device has its keys and is in the
  // directory, every person in the chat has at least one active device, and
  // nothing in view is plaintext user content or failed to decrypt (dice
  // don't count: nobody typed them). Returns { active, missing: [uid] }.
  function labelState(keys, view) {
    const res = { active: false, missing: keys ? missingKeys(keys) : [] };
    if (!D.ready() || !keys) return res;
    if (!activeB(keys.byUid.get(me())).some((b) => b.device_id === D.device.deviceId)) return res;
    if (res.missing.length) return res;
    for (const e of view.msgs.values()) {
      if (e.data.not_encrypted) return res;
      // not for this device (sent before it existed) and daily key already
      // deleted (forward secrecy) aren't failures
      if (e.data.undecryptable && e.data.undecryptable !== "not_for_this_device" && !pastItsTime(e.data.undecryptable)) return res;
    }
    res.active = true;
    return res;
  }

  // ---------- key changes (per person) ----------
  // Look at everyone's active devices in this chat; returns the uids whose
  // devices changed since this device last saw them. DMs first carry over
  // E1's per-conversation record so updating raises no false alarm.
  function checkKeys(ctx, keys) {
    if (ctx.scope === "dm" && ctx.other && me()) KW.migrateChat(store, ctx.id, me(), ctx.other);
    const changed = [];
    for (const uid of keys.members) {
      const list = keys.byUid.get(uid);
      if (list && KW.checkPerson(store, uid, list)) changed.push(uid);
    }
    return changed;
  }
  // The notice lines for a chat: one per person whose code changed.
  function changeNotices(keys, nameOf) {
    if (!keys) return [];
    const out = [];
    for (const uid of keys.members) {
      if (!KW.changed(store, uid)) continue;
      out.push(uid === me() ? "Your security code changed: a device was added to or removed from your account"
        : nameOf(uid) + "'s security code changed");
    }
    return out;
  }

  // ---------- the safety code sheet (the same code in DMs and groups) ----------
  const vui = { sheet: $("dm-verify"), lead: $("dm-verify-lead"), code: $("dm-verify-code"), state: $("dm-verify-state"),
    mark: $("dm-verify-mark"), close: $("dm-verify-close") };
  let verifyFor = null;
  async function openVerify(ctx, uid, name) {
    verifyFor = uid;
    KW.clearChanged(store, uid);
    if (me()) KW.clearChanged(store, me());
    document.dispatchEvent(new CustomEvent("orbit:verify", { detail: { uid } }));
    vui.code.replaceChildren();
    vui.state.textContent = "";
    vui.mark.hidden = true;
    vui.lead.textContent = "Loading\u2026";
    T.openSheet(vui.sheet);
    const keys = await keysOf(ctx);
    if (verifyFor !== uid) return;
    const mine = keys ? activeB(keys.byUid.get(me())) : [], theirs = keys ? activeB(keys.byUid.get(uid)) : [];
    if (!mine.length || !theirs.length) {
      vui.lead.textContent = "Encryption isn't set up between you and " + name + " yet, so there's no safety code to compare.";
      return;
    }
    const code = await E.safetyCode(mine.concat(theirs).map((b) => b.ed25519_pub));
    if (verifyFor !== uid) return;
    vui.lead.textContent = "Compare these numbers with " + name + ", in person or on a call. If they're the same on both phones, nobody else (the server included) can read what you send each other. It's the same code in your DM and in every group you share.";
    vui.code.replaceChildren(...code.map((g) => el("li", "", g)));
    const joined = code.join(" ");
    const done = () => { vui.state.textContent = "You marked this code as verified on this device."; vui.mark.hidden = true; };
    if (KW.isVerified(store, uid, joined)) done();
    else vui.mark.hidden = false;
    vui.mark.onclick = () => { KW.markVerified(store, uid, joined); done(); };
  }
  vui.close.addEventListener("click", () => vui.sheet.close());

  // What the reporter's phone sends for an encrypted message: its own
  // decrypted copy of that ONE message, as text.
  const ATT_WORDS = { photo: "Photo", video: "Video", file: "File", voice: "Voice message", doodle: "Doodle",
    viewonce: "View-once photo" };
  function reportCopy(d) {
    if (d.data && d.data.secret) {
      const s = d.data.secret;
      return ATT_WORDS[s.type] + " (" + s.mime + ", " + s.size + " bytes" + (s.type === "file" ? ", \u201C" + s.name + "\u201D" : "") + ")";
    }
    if (d.kind === "poll") return "Poll: " + d.data.question + "\n" + d.data.options.map((x) => "\u2022 " + x).join("\n");
    if (d.kind === "plan") return "Plan: " + d.data.title + (d.data.when ? "\nWhen: " + d.data.when : "") + (d.data.place ? "\nWhere: " + d.data.place : "");
    return d.body;
  }
  // For an encrypted attachment: the key to THIS ONE attachment, which the
  // reporter's phone gives the admin. Null for anything else.
  function reportKey(d) {
    const s = d.data && d.data.secret;
    return s ? { key: s.key, nonce: s.nonce, chunks: s.chunks } : null;
  }
  // One line for the chat lists
  function previewOf(d) {
    if (d.undecryptable) return pastItsTime(d.undecryptable) ? EXPIRED_KEY : UNDECRYPTABLE;
    if (d.data && d.data.secret) {
      const t = d.data.secret.type;
      return ({ photo: "\uD83D\uDCF7 Photo", video: "\uD83C\uDFA5 Video", voice: "\uD83C\uDFA4 Voice message",
        doodle: "\u270F\uFE0F Doodle", viewonce: "\uD83D\uDCF7 Photo \u00B7 view once" })[t] || "\uD83D\uDCCE " + d.data.name;
    }
    if (d.kind === "poll") return "\uD83D\uDCCA " + d.data.question;
    if (d.kind === "plan") return "\uD83D\uDCC5 " + d.data.title;
    return d.body;
  }

  window.OrbitSecure = { createChat, decorate, labelState, staleUsers, EXPIRED_KEY, checkKeys, changeNotices, openVerify, reportCopy, reportKey, previewOf,
    keysOf, lockIcon, UNDECRYPTABLE, store };
})();
