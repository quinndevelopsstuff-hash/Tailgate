// Orbit DMs tab: conversation list, one open conversation (a chat
// view that shares the group view's bubbles, composer and long-press menu),
// new-message picker, block/unblock, report, and the unread badge.
// All user text goes through textContent; nothing user-supplied reaches innerHTML.
//
// Phase E1: DM text is end-to-end encrypted. Messages arrive as envelopes
// (kind "enc"); they're decrypted here (OrbitE2EE.decryptDM, keys from
// devices.js) before the chat view sees them, and sent as envelopes. Polls,
// plans, dice, files, photos, voice and view-once stay plaintext until a
// later phase and carry a "not encrypted yet" tag.
(() => {
  "use strict";
  const T = window.Tailgate;
  const E = window.OrbitE2EE;
  const KW = window.OrbitKeyWatch;
  const D = T && T.e2ee;
  if (!T || !E || !D || !KW) return;
  const { socket, el, state } = T;
  const $ = (id) => document.getElementById(id);

  const ui = {
    pane: $("pane-dms"), home: $("dm-home"), list: $("dm-list"), empty: $("dm-empty"), newBtn: $("dm-new-btn"),
    convo: $("dm-convo"), back: $("dm-back"), avatar: $("dm-avatar"), name: $("dm-name"), sub: $("dm-sub"),
    more: $("dm-more"), call: $("dm-call"), banner: $("dm-banner"), composer: $("dm-composer"), input: $("dm-input"),
    badge: $("dm-badge"), welcome: $("welcome"),
    newDialog: $("dm-new"), contacts: $("dm-contacts"), contactsEmpty: $("dm-contacts-empty"), newClose: $("dm-new-close"),
    options: $("dm-options"), optionsTitle: $("dm-options-title"), optionsClose: $("dm-options-close"), blockBtn: $("dm-block-btn"),
    settings: $("settings"), blockedSection: $("blocked-section"), blockedList: $("blocked-list"),
    label: $("dm-e2ee-label"), keychange: $("dm-keychange"), headLock: $("dm-head-lock"),
    verifyBtn: $("dm-verify-btn"), verify: $("dm-verify"), verifyLead: $("dm-verify-lead"), verifyCode: $("dm-verify-code"),
    verifyState: $("dm-verify-state"), verifyMark: $("dm-verify-mark"), verifyClose: $("dm-verify-close"),
  };

  const convs = new Map();   // conversation id -> { data, li, label, preview, dot, sub }
  let current = null;        // header of the open conversation: { id, other, other_name, removed, can_send }
  const me = () => (state.me ? state.me.uid : null);

  const isOpen = (convId) => !!current && current.id === convId;
  const openAndVisible = (convId) => isOpen(convId) && !ui.pane.hidden && ui.welcome.hidden && !document.hidden;

  // ---------- the conversation view ----------
  const view = T.createChatView({
    messages: $("dm-messages"), scroller: $("dm-scroller"), seenRow: $("dm-seen"), typing: $("dm-typing"),
    replyBar: $("dm-reply-bar"), replyName: $("dm-reply-name"), replySnippet: $("dm-reply-snippet"),
    replyCancel: $("dm-reply-cancel"), input: ui.input, send: $("dm-send"), composer: ui.composer,
    seenMode: "dm",
    hideAuthors: true,   // only two people; your bubbles are blue
    visible: () => !!current && !ui.pane.hidden && !ui.convo.hidden && ui.welcome.hidden,
    backend: {
      send: (payload, cb) => { sendEncrypted(current.id, payload).then((res) => cb(null, res), () => cb(null, { ok: false, error: "encrypt_failed" })); },
      react: (id, emoji, cb) => socket.timeout(6000).emit("dm_react", { conv: current.id, id, emoji }, cb),
      seen: (id) => { socket.emit("dm_seen", { conv: current.id, id }); setUnread(current.id, false); },
      typing: () => socket.emit("dm_typing", { conv: current.id }),
      report: (entry) => report(entry),
      // the "+" menu: every one of these is checked as a participant on the server
      post: (payload, cb) => socket.timeout(8000).emit("dm_post", Object.assign({ conv: current.id }, payload), cb),
      vote: (id, choice, cb) => socket.timeout(6000).emit("dm_vote", { conv: current.id, id, choice }, cb),
      closePoll: (id, cb) => socket.timeout(6000).emit("dm_poll_close", { conv: current.id, id }, cb),
      viewOnce: (id, cb) => socket.timeout(6000).emit("dm_viewonce_open", { conv: current.id, id }, cb),
      attachHeaders: () => ({ "X-Conv": current.id }),
    },
    plusBtn: $("dm-attach-btn"), uploads: $("dm-uploads"),
    onSendError: (err) => {
      if (err === "user_removed" || err === "cant_message" || err === "blocked") loadConversation(current.id);
      if (err === "no_keys" || err === "no_device" || err === "devices_changed") { D.invalidate(current.id); refreshE2EE(); }
    },
    decorate: (e) => decorate(e),
  });

  // =====================================================================
  // End-to-end encryption
  // =====================================================================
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

  const UNDECRYPTABLE = "Couldn't decrypt this message";
  const results = new Map();   // "conv:id" -> display message (decrypt once per message)
  const seenIds = new Map();   // conv -> Map client_id -> message id (replay check)
  const seenFor = (conv) => { if (!seenIds.has(conv)) seenIds.set(conv, new Map()); return seenIds.get(conv); };

  // One queue for everything that decrypts, so messages reach the view in
  // the order the server sent them even though decryption is async.
  let chain = Promise.resolve();
  const enqueue = (fn) => { const p = chain.then(fn); chain = p.catch(() => {}); return p; };

  // The displayable form of a server message. Plaintext kinds pass through
  // (marked not_encrypted unless they're server system lines); "enc" ones
  // are verified + decrypted, or become "Couldn't decrypt this message".
  async function prepare(m, keys) {
    if (m.kind !== "enc") {
      if (m.kind !== "system") m.not_encrypted = true;
      return m;
    }
    const k = m.conv + ":" + m.id;
    if (results.has(k)) return Object.assign({}, results.get(k), { reactions: m.reactions, expires_at: m.expires_at, name: m.name });
    let out = null;
    const fail = (reason) => Object.assign({}, m, { kind: "text", body: UNDECRYPTABLE, reply_to: null, reply: null, undecryptable: reason });
    if (!D.ready()) return fail("no_device");   // not cached: retried once keys are ready
    for (let attempt = 0; attempt < 2 && !out; attempt++) {
      const ks = (attempt === 0 && keys) || await D.keysFor(m.conv);
      if (!ks) return fail("no_keys");
      const senderKeys = new Map();
      for (const b of ks.me.concat(ks.other)) if (b.uid === m.author) senderKeys.set(b.device_id, b.ed25519_pub);
      const r = await E.decryptDM(m.envelope, m.conv, D.device, senderKeys, seenFor(m.conv), m.id);
      if (r.ok) {
        const rt = typeof r.plain.reply_to === "string" && r.plain.reply_to.length <= 64 ? r.plain.reply_to : null;
        out = Object.assign({}, m, { kind: "text", body: r.plain.body, reply_to: rt, reply: null, e2ee: true });
      } else if (r.reason === "unknown_sender" && attempt === 0) {
        D.invalidate(m.conv);   // maybe a device added since we fetched keys
      } else {
        out = fail(r.reason);
      }
    }
    if (!out) out = fail("unknown_sender");
    delete out.envelope;
    results.set(k, out);
    return Object.assign({}, out);
  }

  // Reply quotes of encrypted messages are built here from messages this
  // device has already decrypted (the server doesn't know the reply target).
  function quoteOf(target) {
    if (!target || target.undecryptable) return null;
    const body = target.body.length > 120 ? target.body.slice(0, 120).trimEnd() + "\u2026" : target.body;
    return { id: target.id, expired: false, author: target.author, name: target.name, body };
  }
  function fillReply(d, batch) {
    if (!d.e2ee || d.reply_to == null) return d;
    const fromBatch = batch && batch.get(d.reply_to);
    const fromView = view.msgs.get(String(d.reply_to));
    d.reply = quoteOf(fromBatch || (fromView && fromView.data)) || { id: d.reply_to, expired: true };
    return d;
  }

  // lock on encrypted bubbles, "not encrypted yet" on plaintext ones
  function decorate(e) {
    if (e.system) return;
    const d = e.data;
    for (const old of e.bubble.querySelectorAll(":scope > .e2ee-mark")) old.remove();
    e.li.classList.toggle("undecryptable", !!d.undecryptable);
    if (d.e2ee) {
      const mark = el("span", "e2ee-mark e2ee-lock");
      mark.title = "End-to-end encrypted";
      mark.setAttribute("aria-label", "End-to-end encrypted");
      mark.appendChild(lockIcon(11));
      e.bubble.appendChild(mark);
    } else if (d.not_encrypted) {
      e.bubble.appendChild(el("span", "e2ee-mark e2ee-plain", "not encrypted yet"));
    }
  }

  // ---- the label, the header lock, the banner, key changes ----
  let keysNow = null;   // keys of the open conversation, when known
  const store = {
    get: (k) => { try { return localStorage.getItem(k); } catch (_e) { return null; } },
    set: (k, val) => { try { localStorage.setItem(k, val); } catch (_e) { /* private mode */ } },
    del: (k) => { try { localStorage.removeItem(k); } catch (_e) { /* ignore */ } },
  };
  const active = (list) => list.filter((b) => !b.removed);

  // "Active" (Addition A) means ALL of: this device has its keys and is in
  // the directory, the other person has at least one key, and nothing in
  // this chat is plaintext or failed to decrypt. Anything else: no label.
  function e2eeActive() {
    if (!current || !D.ready() || !keysNow || keysNow.conv !== current.id) return false;
    if (!active(keysNow.me).some((b) => b.device_id === D.device.deviceId)) return false;
    if (!active(keysNow.other).length) return false;
    for (const e of view.msgs.values()) {
      if (e.data.not_encrypted) return false;
      if (e.data.undecryptable && e.data.undecryptable !== "not_for_this_device") return false;
    }
    return true;
  }

  function renderE2EE() {
    const on = e2eeActive();
    ui.label.hidden = !on;
    ui.headLock.hidden = !on;
    const changed = current ? store.get(KW.keys.change(current.id)) : null;
    ui.keychange.textContent = changed === "other" ? current.other_name + "'s security code changed"
      : changed ? "Your security code changed: a device was added to or removed from your account" : "";
    ui.keychange.hidden = !ui.keychange.textContent;
    setHeader(current, true);
  }

  // Compare BOTH people's active device keys (what the safety code covers)
  // with what this device saw last time: a new phone, a reinstall or a
  // removed device on either account. Show the notice and drop "verified";
  // chatting goes on. (keywatch.js; tested in tests/js/keywatch.test.js)
  function checkKeyChange(conv, keys) {
    const changed = KW.checkChat(store, conv, keys);
    if (changed && isOpen(conv)) {
      T.showStatus((changed === "other" ? current.other_name + "'s security code changed." : "Your security code changed.")
        + " You can verify it in the conversation options.", 4000);
    }
  }

  async function refreshE2EE() {
    if (!current) return;
    const conv = current.id;
    await D.whenSettled();
    const ks = D.ready() ? await D.keysFor(conv) : null;
    if (!isOpen(conv)) return;
    keysNow = ks ? Object.assign({ conv }, ks) : null;
    if (ks) checkKeyChange(conv, ks);
    renderE2EE();
  }

  // ---- sending ----
  async function sendEncrypted(conv, payload) {
    await D.whenSettled();
    if (!D.ready()) return { ok: false, error: D.status === "too_many" ? "too_many_devices" : "no_device" };
    for (let attempt = 0; attempt < 2; attempt++) {
      const ks = await D.keysFor(conv);
      if (!ks) return { ok: false, error: "encrypt_failed" };
      const recipients = active(ks.me).concat(active(ks.other));
      if (!active(ks.other).length) return { ok: false, error: "no_keys" };
      if (!recipients.some((b) => b.device_id === D.device.deviceId) && attempt === 0) { D.invalidate(conv); continue; }
      const plain = { kind: "text", body: payload.body, reply_to: payload.reply_to != null ? payload.reply_to : null, fuse: payload.fuse || null };
      const envelope = await E.encryptDM(conv, D.device, recipients, plain);
      const res = await new Promise((resolve) => {
        const data = { conv, envelope };
        if (payload.fuse) data.fuse = payload.fuse;
        socket.timeout(8000).emit("dm_send", data, (err, r) => resolve(err ? { ok: false, error: "timeout" } : r));
      });
      if (res.ok || attempt === 1 || (res.error !== "devices_changed" && res.error !== "unknown_device")) {
        if (res.error === "timeout") return { ok: false, error: "network" };
        return res;
      }
      D.invalidate(conv);   // someone's devices changed: refetch and try once more
    }
    return { ok: false, error: "devices_changed" };
  }

  // ---- verify sheet ----
  async function openVerify() {
    if (!current) return;
    const conv = current.id, name = current.other_name;
    store.del(KW.keys.change(conv));
    renderE2EE();
    ui.verifyCode.replaceChildren();
    ui.verifyState.textContent = "";
    ui.verifyMark.hidden = true;
    ui.verifyLead.textContent = "Loading…";
    T.openSheet(ui.verify);
    await D.whenSettled();
    const ks = D.ready() ? await D.keysFor(conv) : null;
    if (!isOpen(conv)) return;
    if (!ks || !active(ks.other).length || !active(ks.me).length) {
      ui.verifyLead.textContent = "Encryption isn't set up in this conversation yet, so there's no safety code to compare.";
      return;
    }
    const code = await D.safetyCode(ks);
    ui.verifyLead.textContent = "Compare these numbers with " + name + ", in person or on a call. If they're the same on both phones, nobody else (the server included) can read your messages.";
    ui.verifyCode.replaceChildren(...code.map((g) => el("li", "", g)));
    const joined = code.join(" ");
    const verified = store.get("orbit-verified:" + conv) === joined;
    ui.verifyState.textContent = verified ? "You marked this code as verified on this device." : "";
    ui.verifyMark.hidden = verified;
    ui.verifyMark.onclick = () => {
      store.set("orbit-verified:" + conv, joined);
      ui.verifyState.textContent = "You marked this code as verified on this device.";
      ui.verifyMark.hidden = true;
    };
  }
  ui.label.addEventListener("click", openVerify);
  ui.verifyBtn.addEventListener("click", () => { ui.options.close(); openVerify(); });
  ui.verifyClose.addEventListener("click", () => ui.verify.close());

  document.addEventListener("orbit:e2ee", () => {
    if (current) loadConversation(current.id);
    refreshList();
  });
  document.addEventListener("orbit:keys", (ev) => {
    const conv = ev.detail.conv;
    if (current && (!conv || conv === current.id)) refreshE2EE();
  });

  // ---------- list ----------
  function renderBadge() {
    let n = 0;
    for (const c of convs.values()) if (c.data.unread) n++;
    ui.badge.hidden = n === 0;
    ui.badge.textContent = n > 9 ? "9+" : String(n);
    if (T.setAppBadge) T.setAppBadge(n);
    $("tab-dms").setAttribute("aria-label", n ? "DMs, " + n + " unread" : "DMs");
  }

  function setUnread(convId, unread) {
    const c = convs.get(convId);
    if (!c || c.data.unread === unread) return;
    c.data.unread = unread;
    c.li.classList.toggle("unread", unread);
    c.dot.hidden = !unread;
    renderBadge();
  }

  function buildRow(d) {
    const li = el("li", "dm-row");
    li.dataset.id = d.id;
    const b = el("button", "dm-row-btn");
    b.type = "button";
    const av = el("span", "avatar big", T.initials(d.other_name));
    av.style.setProperty("background", T.colorFor(d.other));
    const mid = el("span", "dm-row-mid");
    const top = el("span", "dm-row-top");
    const nm = el("span", "dm-row-name", d.other_name);
    const sub = el("span", "dm-row-removed", "user removed");
    sub.hidden = !d.removed;
    top.append(nm, sub);
    const preview = el("span", "dm-row-preview");
    mid.append(top, preview);
    const right = el("span", "dm-row-right");
    const label = el("span", "dm-row-left");
    const dot = el("span", "dot-unread");
    dot.setAttribute("aria-label", "unread");
    right.append(label, dot);
    b.append(av, mid, right);
    li.appendChild(b);
    b.addEventListener("click", () => openConversation({ id: d.id, other: d.other, other_name: d.other_name, removed: d.removed, can_send: !d.removed }));
    const entry = { data: d, li, label, preview, dot, sub, nm };
    fillRow(entry);
    return entry;
  }

  function fillRow(c) {
    const d = c.data;
    c.nm.textContent = d.other_name;
    c.sub.hidden = !d.removed;
    let body = d.last.body;
    if (d.last.kind === "enc") {
      const k = d.id + ":" + d.last.id;
      body = results.has(k) ? results.get(k).body : "Encrypted message";
      if (!results.has(k) && d.last.envelope) previewDecrypt(c);
    }
    c.preview.textContent = (d.last.author === me() && d.last.kind !== "system" ? "You: " : "") + body.replace(/\s+/g, " ");
    c.dot.hidden = !d.unread;
    c.li.classList.toggle("unread", !!d.unread);
    T.applyEmber(c.li, c.label, d.last.created_at, d.last.expires_at, T.now());
  }

  function previewDecrypt(c) {
    const d = c.data, last = d.last;
    if (!D.ready() || last.pending) return;
    last.pending = true;
    enqueue(() => prepare({ id: last.id, conv: d.id, author: last.author, kind: "enc", envelope: last.envelope,
      created_at: last.created_at, expires_at: last.expires_at })).then(() => {
      if (convs.get(d.id) === c && c.data.last === last) fillRow(c);
    });
  }

  function renderList(list) {
    const seen = new Set();
    for (const d of list) {
      seen.add(d.id);
      const c = convs.get(d.id);
      if (c) { c.data = d; fillRow(c); }
      else convs.set(d.id, buildRow(d));
    }
    for (const id of [...convs.keys()]) {
      if (!seen.has(id)) { convs.get(id).li.remove(); convs.delete(id); }
    }
    // newest first (server order)
    ui.list.replaceChildren(...list.map((d) => convs.get(d.id).li));
    ui.empty.hidden = convs.size > 0;
    if (current && convs.has(current.id) && openAndVisible(current.id)) setUnread(current.id, false);
    renderBadge();
  }

  let listTimer = null;
  function refreshList() {
    clearTimeout(listTimer);
    listTimer = setTimeout(() => {
      socket.emit("dm_list", (res) => { if (res && res.ok) renderList(res.conversations); });
    }, 50);
  }

  // ---------- opening a conversation ----------
  function setHeader(h, fromE2EE) {
    if (!h) return;
    if (!current || current.id !== h.id) { view.setFuse(null); keysNow = null; }   // a short fuse belongs to one conversation
    current = h;
    ui.name.textContent = h.other_name;
    ui.avatar.textContent = T.initials(h.other_name);
    ui.avatar.style.setProperty("background", T.colorFor(h.other));
    let banner = "";
    if (h.removed) banner = h.other_name + " was removed from Orbit. You can still read this conversation, but you can't reply.";
    else if (!h.can_send) banner = "You can't message " + h.other_name + " right now.";
    ui.sub.textContent = h.removed ? "user removed" : "";
    // encryption notes don't hide the composer ("+" items still work)
    let note = "";
    if (!banner) {
      if (D.status === "too_many") note = "This device can't send encrypted messages: you already have " + D.max + " devices. Remove one in the menu, under Encryption devices.";
      else if (D.status === "error") note = "Encryption keys aren't set up on this device. Reopen Orbit to try again.";
      else if (keysNow && keysNow.conv === h.id && !active(keysNow.other).length) note = h.other_name + " hasn't set up encrypted messages yet. Text messages can be sent once they open the latest Orbit on their phone.";
    }
    ui.banner.textContent = banner || note;
    ui.banner.hidden = !(banner || note);
    ui.composer.hidden = !!banner;
    view.canSend = !banner;
    // the phone button: only where you could message them (never across a
    // block). It stays visible when calls are switched off on the server;
    // tapping it then says so (calls.js).
    ui.call.hidden = !!banner || !T.startCall;
    if (banner) view.setFuse(null);
    view.updateSendState();
    if (!fromE2EE) { ui.label.hidden = !e2eeActive(); ui.headLock.hidden = ui.label.hidden; }
  }

  function showConvo(on) {
    ui.convo.hidden = !on;
    ui.home.hidden = on;
  }

  function openConversation(h) {
    if (!current || current.id !== h.id) {
      view.cancelReply();
      view.clearTypers();
      view.clearInput();
      view.replaceAll([]);
      view.seenUpto = null;
      view.lastSeenSent = null;
    }
    setHeader(h);
    showConvo(true);
    loadConversation(h.id);
  }

  function loadConversation(convId) {
    socket.timeout(8000).emit("dm_history", { conv: convId }, (err, res) => {
      if (!current || current.id !== convId) return;
      if (err) { T.showStatus("Couldn't load the conversation. Check your connection.", 3000); return; }
      if (!res.ok) {
        T.showStatus(T.ERRORS[res.error] || "That conversation isn't available.", 3000);
        closeConversation();
        return;
      }
      setHeader(res.conversation);
      enqueue(async () => {
        await D.whenSettled();
        const keys = D.ready() ? await D.keysFor(convId) : null;
        const shown = [];
        for (const m of res.messages) shown.push(await prepare(m, keys));
        if (!current || current.id !== convId) return;
        const batch = new Map(shown.map((d) => [d.id, d]));
        for (const d of shown) fillReply(d, batch);
        view.seenUpto = res.seen_upto;
        view.replaceAll(shown);
        view.maybeMarkSeen();
        requestAnimationFrame(view.maybeMarkSeen);
        await refreshE2EE();
      });
    });
  }

  function closeConversation() {
    T.closeMenu();
    current = null;
    keysNow = null;
    ui.label.hidden = true;
    ui.headLock.hidden = true;
    ui.keychange.hidden = true;
    view.cancelReply();
    view.clearTypers();
    view.replaceAll([]);
    showConvo(false);
    refreshList();
  }

  // Start (or reopen) a DM with someone: from the picker or the online list.
  function openDM(uid) {
    if (!T.rulesOk()) { T.showRules(); return; }
    T.showPane("pane-dms");
    socket.timeout(8000).emit("dm_open", { uid }, (err, res) => {
      if (err) { T.showStatus("Couldn't start that conversation. Check your connection.", 3000); return; }
      if (!res.ok) {
        const msg = {
          you_blocked: "You've blocked " + T.nameOf(uid) + ". Unblock them in the menu first.",
          not_allowed: "That person isn't on the guest list.",
          self: "That's you!",
        }[res.error] || "Couldn't start that conversation.";
        T.showStatus(msg, 3500);
        return;
      }
      openConversation(res.conversation);
    });
  }
  T.openDM = openDM;
  T.currentDM = () => current;
  ui.call.addEventListener("click", () => { if (current && T.startCall) T.startCall(current); });

  // ---------- new message picker ----------
  ui.newBtn.addEventListener("click", () => {
    if (!T.rulesOk()) { T.showRules(); return; }
    ui.contacts.replaceChildren(el("li", "muted small", "Loading…"));
    ui.contactsEmpty.hidden = true;
    T.openSheet(ui.newDialog);
    socket.timeout(8000).emit("dm_contacts", (err, res) => {
      ui.contacts.replaceChildren();
      if (err || !res.ok) { ui.contacts.appendChild(el("li", "muted small", "Couldn't load the guest list.")); return; }
      ui.contactsEmpty.hidden = res.users.length > 0;
      for (const u of res.users) {
        const li = el("li");
        const b = el("button", "contact");
        b.type = "button";
        const av = el("span", "avatar big", T.initials(u.name));
        av.style.setProperty("background", T.colorFor(u.uid));
        const txt = el("span", "contact-text");
        txt.append(el("span", "contact-name", u.name));
        b.append(av, txt);
        if (u.online) b.appendChild(el("span", "contact-online", "online"));
        b.addEventListener("click", () => { ui.newDialog.close(); openDM(u.uid); });
        li.appendChild(b);
        ui.contacts.appendChild(li);
      }
    });
  });
  ui.newClose.addEventListener("click", () => ui.newDialog.close());

  // ---------- block / unblock ----------
  ui.more.addEventListener("click", () => {
    if (!current) return;
    ui.optionsTitle.textContent = current.other_name;
    ui.blockBtn.textContent = "Block " + current.other_name;
    T.openSheet(ui.options);
  });
  ui.optionsClose.addEventListener("click", () => ui.options.close());
  ui.blockBtn.addEventListener("click", () => {
    if (!current) return;
    const h = current;
    socket.timeout(8000).emit("dm_block", { uid: h.other }, (err, res) => {
      ui.options.close();
      if (err || !res.ok) { T.showStatus("Couldn't block. Try again.", 3000); return; }
      hideConversation(h.id);
      T.showStatus("Blocked " + h.other_name + ".", 2500);
    });
  });

  function hideConversation(convId) {
    const c = convs.get(convId);
    if (c) { c.li.remove(); convs.delete(convId); }
    ui.empty.hidden = convs.size > 0;
    renderBadge();
    if (isOpen(convId)) closeConversation();
  }

  document.addEventListener("tailgate:settings", () => {
    socket.emit("dm_blocks", (res) => {
      if (!res || !res.ok) return;
      ui.blockedSection.hidden = res.users.length === 0;
      ui.blockedList.replaceChildren(...res.users.map((u) => {
        const li = el("li");
        const b = el("button", "btn ghost small-btn", "Unblock");
        b.type = "button";
        b.addEventListener("click", () => {
          b.disabled = true;
          socket.emit("dm_unblock", { uid: u.uid }, (r) => {
            if (r && r.ok) {
              li.remove();
              ui.blockedSection.hidden = ui.blockedList.children.length === 0;
              refreshList();
            } else {
              b.disabled = false;
            }
          });
        });
        li.append(el("span", "", u.name), b);
        return li;
      }));
    });
  });

  // ---------- report ----------
  function report(entry) {
    if (!current) return;
    if (entry.data.undecryptable) { T.showStatus("A message that couldn't be decrypted can't be reported.", 3000); return; }
    const enc = !!entry.data.e2ee;
    const ok = window.confirm(enc
      ? "Report this message to the admin? It's end-to-end encrypted, so your phone sends them a decrypted copy of this one message, marked as provided by you, with who sent it and when. Nothing else from this conversation."
      : "Report this message to the admin? They'll see this one message, who sent it and when. Nothing else from this conversation.");
    if (!ok) return;
    const data = { conv: current.id, id: entry.data.id };
    if (enc) data.copy = entry.data.body;
    socket.timeout(8000).emit("dm_report", data, (err, res) => {
      if (err || !res.ok) T.showStatus(res && T.ERRORS[res.error] ? T.ERRORS[res.error] : "Couldn't report that.", 3000);
      else T.showStatus("Reported to the admin.", 2500);
    });
  }

  // ---------- navigation ----------
  ui.back.addEventListener("click", closeConversation);
  document.addEventListener("tailgate:escape", () => { if (current && !ui.pane.hidden) closeConversation(); });
  document.addEventListener("tailgate:tab", (ev) => {
    if (ev.detail.pane !== "pane-dms") return;
    refreshList();
    if (current) { view.scrollToBottom(); view.maybeMarkSeen(); }
  });

  // ---------- live events (only ever sent to this conversation's room) ----------
  socket.on("hello", () => {
    refreshList();
    if (current) loadConversation(current.id);   // reconnect: catch up
  });

  socket.on("dm_message", (raw) => enqueue(async () => {
    const m = fillReply(await prepare(raw));
    const mine = m.author === me();
    if (isOpen(m.conv)) {
      view.clearTyper(m.author);
      view.add(m, { forceScroll: mine, live: true });
      renderE2EE();
    }
    const c = convs.get(m.conv);
    if (!c) { refreshList(); return; }
    c.data.last = { id: m.id, author: m.author, body: m.body.slice(0, 120), kind: raw.kind === "enc" ? "text" : m.kind, created_at: m.created_at, expires_at: m.expires_at };
    // a call log line is only "unread" when it's a missed call
    const counts = m.kind !== "system" || (m.data && m.data.call === "missed");
    c.data.unread = c.data.unread || (!mine && counts && !openAndVisible(m.conv));
    fillRow(c);
    ui.list.prepend(c.li);
    renderBadge();
  }));
  socket.on("dm_removed", (p) => enqueue(() => {
    if (isOpen(p.conv)) { view.remove(p.ids, true); renderE2EE(); }
    for (const id of p.ids) results.delete(p.conv + ":" + id);
    refreshList();
  }));
  socket.on("dm_reactions", (p) => { if (isOpen(p.conv)) view.setReactions(p.id, p.reactions); });
  socket.on("dm_votes", (p) => { if (isOpen(p.conv)) view.setVotes(p.id, p.votes); });
  socket.on("dm_message_data", (p) => { if (isOpen(p.conv)) view.setData(p.id, p.data); });
  socket.on("dm_viewonce_opened", (p) => { if (isOpen(p.conv)) view.setOpened(p.id, p.opened); });
  socket.on("dm_typing", (t) => { if (isOpen(t.conv)) view.setTyper(t.uid, t.name); });
  socket.on("dm_seen", (s) => {
    if (s.uid === me()) { setUnread(s.conv, false); return; }   // read on another of my devices
    if (isOpen(s.conv)) { view.seenUpto = s.id; view.renderSeen(); }
  });
  socket.on("dm_user_removed", (p) => {
    if (isOpen(p.conv)) loadConversation(p.conv);
    refreshList();
  });
  socket.on("dm_hidden", (p) => hideConversation(p.conv));
  socket.on("dm_conv_removed", (p) => {
    if (isOpen(p.conv) && view.msgs.size === 0) {
      closeConversation();
    } else {
      refreshList();
    }
  });

  document.addEventListener("tailgate:user", (ev) => {
    const u = ev.detail;
    for (const c of convs.values()) if (c.data.other === u.uid) { c.data.other_name = u.name; fillRow(c); }
    if (current && current.other === u.uid) setHeader(Object.assign({}, current, { other_name: u.name }));
  });

  document.addEventListener("tailgate:tick", (ev) => {
    const t = ev.detail.now;
    let stale = false;
    for (const c of convs.values()) {
      if (c.data.last.expires_at <= t) stale = true;
      else T.applyEmber(c.li, c.label, c.data.last.created_at, c.data.last.expires_at, t);
    }
    if (stale) refreshList();
  });
})();
