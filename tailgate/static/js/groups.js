// Orbit Chats tab: invite-only groups. Invites at the top (accept/decline),
// your groups by latest activity, one open group (a chat view that shares
// the DM view's bubbles, composer, "+" menu and long-press menu), the group
// info sheet (members, invite, mute, leave; owner: rename, remove, delete)
// and the "New group" sheet. The server checks membership on every event;
// this file only ever shows what it was sent.
// All user text goes through textContent; nothing user-supplied reaches innerHTML.
(() => {
  "use strict";
  const T = window.Tailgate;
  if (!T) return;
  const { socket, el, state } = T;
  const $ = (id) => document.getElementById(id);

  const ui = {
    pane: $("pane-chat"), home: $("g-home"), list: $("g-list"), empty: $("g-empty"), newBtn: $("g-new-btn"),
    groupsCaps: $("g-groups-caps"), invitesSection: $("g-invites-section"), invites: $("g-invites"),
    convo: $("g-convo"), back: $("g-back"), avatar: $("g-avatar"), name: $("g-name"), sub: $("g-sub"), more: $("g-more"),
    badge: $("g-badge"), tab: $("tab-chat"), welcome: $("welcome"),
    // new group
    newDialog: $("g-new"), newForm: $("g-new-form"), newName: $("g-new-name"), newEmoji: $("g-new-emoji"),
    newPeople: $("g-new-people"), newPeopleEmpty: $("g-new-people-empty"), newError: $("g-new-error"),
    newCancel: $("g-new-cancel"), newCreate: $("g-new-create"),
    // group info
    info: $("g-info"), infoTitle: $("g-info-title"), infoSub: $("g-info-sub"), ownerEdit: $("g-owner-edit"),
    editName: $("g-edit-name"), editEmoji: $("g-edit-emoji"), editSave: $("g-edit-save"), mute: $("g-mute"),
    members: $("g-members"), infoError: $("g-info-error"), inviteBtn: $("g-invite-btn"), leaveBtn: $("g-leave-btn"),
    deleteBtn: $("g-delete-btn"), infoClose: $("g-info-close"),
    // invite
    invite: $("g-invite"), invitePeople: $("g-invite-people"), inviteEmpty: $("g-invite-empty"),
    inviteError: $("g-invite-error"), inviteCancel: $("g-invite-cancel"), inviteSend: $("g-invite-send"),
  };

  const ERR = {
    bad_name: "Give the group a name, up to 40 characters.",
    bad_emoji: "Pick one emoji, or leave it empty.",
    too_many_groups: "You're already in as many groups as Orbit allows. Leave one first.",
    group_full: "That group is full.",
    already_member: "They're already in the group.",
    already_invited: "They're already invited.",
    blocked: "You can't invite that person.",
    not_allowed: "That person isn't on the guest list.",
    not_found: "That group isn't available.",
    self: "Use Leave group to leave.",
    forbidden: "Only the group's owner can do that.",
  };
  const errText = (code, fallback) => ERR[code] || T.ERRORS[code] || fallback;

  const groups = new Map();   // group id -> { data, li, ... }
  let current = null;         // header of the open group: { id, name, emoji, members, owner, muted }
  let infoMembers = [];
  const me = () => (state.me ? state.me.uid : null);

  const isOpen = (gid) => !!current && current.id === gid;
  const openAndVisible = (gid) => isOpen(gid) && !ui.pane.hidden && !ui.convo.hidden && ui.welcome.hidden && !document.hidden;

  // emoji if it has one, otherwise initials on a stable pastel
  function paintAvatar(node, id, name, emoji) {
    node.classList.add("g-avatar");
    node.classList.toggle("no-emoji", !emoji);
    node.textContent = emoji || T.initials(name);
    if (emoji) node.style.removeProperty("background");
    else node.style.setProperty("background", T.colorFor(id));
  }
  const membersText = (n) => n + (n === 1 ? " member" : " members");

  // ---------- the group view ----------
  const view = T.createChatView({
    messages: $("messages"), scroller: $("scroller"), seenRow: $("seen-row"), typing: $("typing"),
    replyBar: $("reply-bar"), replyName: $("reply-name"), replySnippet: $("reply-snippet"), replyCancel: $("reply-cancel"),
    input: $("input"), send: $("send"), composer: $("composer"),
    seenMode: "group",
    visible: () => !!current && !ui.pane.hidden && !ui.convo.hidden && ui.welcome.hidden,
    backend: {
      send: (payload, cb) => socket.timeout(8000).emit("g_send", Object.assign({ group: current.id }, payload), cb),
      react: (id, emoji, cb) => socket.timeout(6000).emit("g_react", { group: current.id, id, emoji }, cb),
      seen: (id) => { socket.emit("g_seen", { group: current.id, id }); setUnread(current.id, false); },
      typing: () => socket.emit("g_typing", { group: current.id }),
      report: (entry) => report(entry),
      // the "+" menu: every one of these is checked for membership on the server
      post: (payload, cb) => socket.timeout(8000).emit("g_post", Object.assign({ group: current.id }, payload), cb),
      vote: (id, choice, cb) => socket.timeout(6000).emit("g_vote", { group: current.id, id, choice }, cb),
      closePoll: (id, cb) => socket.timeout(6000).emit("g_poll_close", { group: current.id, id }, cb),
      viewOnce: (id, cb) => socket.timeout(6000).emit("g_viewonce_open", { group: current.id, id }, cb),
      attachHeaders: () => ({ "X-Group": current.id }),
    },
    plusBtn: $("attach-btn"), uploads: $("chat-uploads"),
    onSendError: (err) => { if (err === "not_found" && current) loadGroup(current.id); },
  });

  // ---------- list ----------
  function renderBadge() {
    let n = ui.invites.children.length;
    for (const g of groups.values()) if (g.data.unread) n++;
    ui.badge.hidden = n === 0;
    ui.badge.textContent = n > 9 ? "9+" : String(n);
    ui.tab.setAttribute("aria-label", n ? "Chats, " + n + " new" : "Chats");
  }

  function setUnread(gid, unread) {
    const g = groups.get(gid);
    if (!g || g.data.unread === unread) return;
    g.data.unread = unread;
    fillRow(g);
    renderBadge();
  }

  function buildRow(d) {
    const li = el("li", "dm-row");
    li.dataset.id = d.id;
    const b = el("button", "dm-row-btn");
    b.type = "button";
    const av = el("span", "avatar big");
    const mid = el("span", "dm-row-mid");
    const top = el("span", "dm-row-top");
    const nm = el("span", "dm-row-name");
    const muted = el("span", "dm-row-muted", "muted");
    top.append(nm, muted);
    const preview = el("span", "dm-row-preview");
    mid.append(top, preview);
    const right = el("span", "dm-row-right");
    const label = el("span", "dm-row-left");
    const dot = el("span", "dot-unread");
    dot.setAttribute("aria-label", "unread");
    right.append(label, dot);
    b.append(av, mid, right);
    li.appendChild(b);
    const entry = { data: d, li, av, nm, muted, preview, label, dot };
    b.addEventListener("click", () => openGroup(entry.data));
    fillRow(entry);
    return entry;
  }

  function fillRow(g) {
    const d = g.data;
    paintAvatar(g.av, d.id, d.name, d.emoji);
    g.nm.textContent = d.name;
    g.muted.hidden = !d.muted;
    if (d.last && d.last.expires_at > T.now()) {
      const who = d.last.kind === "system" ? "" : d.last.author === me() ? "You: " : T.nameOf(d.last.author) + ": ";
      g.preview.textContent = who + d.last.body.replace(/\s+/g, " ");
      T.applyEmber(g.li, g.label, d.last.created_at, d.last.expires_at, T.now());
    } else {
      g.preview.textContent = membersText(d.members);
      g.label.textContent = "";
      g.li.classList.remove("ember");
    }
    g.dot.hidden = !d.unread;
    g.li.classList.toggle("unread", !!d.unread);
  }

  function buildInvite(inv) {
    const li = el("li", "g-invite");
    const top = el("div", "g-invite-top");
    const av = el("span", "avatar big");
    paintAvatar(av, inv.id, inv.name, inv.emoji);
    const txt = el("div", "g-invite-text");
    txt.append(el("span", "g-invite-name", inv.name),
      el("span", "g-invite-sub", inv.inviter_name + " invited you \u00B7 " + membersText(inv.members)));
    top.append(av, txt);
    const actions = el("div", "g-invite-actions");
    const decline = el("button", "btn ghost", "Decline");
    decline.type = "button";
    decline.setAttribute("aria-label", "Decline the invite to " + inv.name);
    const accept = el("button", "btn primary", "Accept");
    accept.type = "button";
    accept.setAttribute("aria-label", "Accept the invite to " + inv.name);
    actions.append(decline, accept);
    li.append(top, actions);
    const busy = (on) => { accept.disabled = on; decline.disabled = on; };
    accept.addEventListener("click", () => {
      if (!T.rulesOk()) { T.showRules(); return; }
      busy(true);
      socket.timeout(8000).emit("g_invite_accept", { invite: inv.id }, (err, res) => {
        busy(false);
        if (err) { T.showStatus("Couldn't accept. Check your connection.", 3000); return; }
        if (!res.ok) {
          T.showStatus(res.error === "not_found" ? "That invite has expired." : errText(res.error, "Couldn't accept."), 3500);
          refreshList();
          return;
        }
        li.remove();
        openGroup(res.group);
        refreshList();
      });
    });
    decline.addEventListener("click", () => {
      busy(true);
      socket.timeout(8000).emit("g_invite_decline", { invite: inv.id }, () => { li.remove(); refreshList(); });
    });
    return li;
  }

  function renderList(res) {
    ui.invites.replaceChildren(...res.invites.map(buildInvite));
    ui.invitesSection.hidden = res.invites.length === 0;
    const seen = new Set();
    for (const d of res.groups) {
      seen.add(d.id);
      const g = groups.get(d.id);
      if (g) { g.data = d; fillRow(g); }
      else groups.set(d.id, buildRow(d));
    }
    for (const id of [...groups.keys()]) {
      if (!seen.has(id)) { groups.get(id).li.remove(); groups.delete(id); }
    }
    // latest activity first (server order)
    ui.list.replaceChildren(...res.groups.map((d) => groups.get(d.id).li));
    ui.empty.hidden = groups.size > 0 || res.invites.length > 0;
    ui.groupsCaps.hidden = groups.size === 0 || res.invites.length === 0;
    if (current && openAndVisible(current.id)) setUnread(current.id, false);
    renderBadge();
  }

  let listTimer = null;
  function refreshList() {
    clearTimeout(listTimer);
    listTimer = setTimeout(() => {
      socket.emit("g_list", (res) => { if (res && res.ok) renderList(res); });
    }, 50);
  }

  // ---------- opening a group ----------
  function setHeader(h) {
    if (!current || current.id !== h.id) view.setFuse(null);   // a short fuse belongs to one chat
    current = h;
    paintAvatar(ui.avatar, h.id, h.name, h.emoji);
    ui.name.textContent = h.name;
    ui.sub.textContent = membersText(h.members) + (h.muted ? " \u00B7 muted" : "");
    ui.sub.classList.add("g-members-sub");
    view.canSend = true;
    view.updateSendState();
  }

  function showConvo(on) {
    ui.convo.hidden = !on;
    ui.home.hidden = on;
  }

  function openGroup(h) {
    if (!current || current.id !== h.id) {
      view.cancelReply();
      view.clearTypers();
      view.clearInput();
      view.replaceAll([]);
      view.seenBy = new Map();
      view.lastSeenSent = null;
    }
    T.showPane("pane-chat");
    setHeader({ id: h.id, name: h.name, emoji: h.emoji, members: h.members, owner: !!h.owner, muted: !!h.muted });
    showConvo(true);
    loadGroup(h.id);
  }

  function loadGroup(gid) {
    socket.timeout(8000).emit("g_history", { group: gid }, (err, res) => {
      if (!current || current.id !== gid) return;
      if (err) { T.showStatus("Couldn't load the group. Check your connection.", 3000); return; }
      if (!res.ok) {
        T.showStatus(errText(res.error, "That group isn't available."), 3000);
        closeGroup();
        return;
      }
      setHeader(res.group);
      view.seenBy = new Map(Object.entries(res.seen));
      view.lastSeenSent = res.seen[me()] || null;
      view.replaceAll(res.messages);
      view.maybeMarkSeen();
      requestAnimationFrame(view.maybeMarkSeen);
    });
  }

  function closeGroup() {
    T.closeMenu();
    for (const d of [ui.info, ui.invite]) if (d.open) d.close();
    current = null;
    view.cancelReply();
    view.clearTypers();
    view.replaceAll([]);
    view.setFuse(null);
    showConvo(false);
    refreshList();
  }

  // ---------- pick people (new group, invite) ----------
  function pickList(list, users, onChange) {
    list.replaceChildren(...users.map((u) => {
      const li = el("li");
      const row = el("label", "contact");
      const av = el("span", "avatar big", T.initials(u.name));
      av.style.setProperty("background", T.colorFor(u.uid));
      const txt = el("span", "contact-text");
      txt.append(el("span", "contact-name", u.name));
      if (u.online) txt.append(el("span", "contact-online", "online"));
      const box = document.createElement("input");
      box.type = "checkbox";
      box.value = u.uid;
      box.setAttribute("aria-label", "Invite " + u.name);
      box.addEventListener("change", onChange || (() => {}));
      row.append(av, txt, box);
      li.appendChild(row);
      return li;
    }));
  }
  const picked = (list) => [...list.querySelectorAll("input:checked")].map((b) => b.value);
  const showErr = (node, text) => { node.textContent = text || ""; node.hidden = !text; };

  // ---------- new group ----------
  ui.newBtn.addEventListener("click", () => {
    if (!T.rulesOk()) { T.showRules(); return; }
    ui.newName.value = "";
    ui.newEmoji.value = "";
    showErr(ui.newError, "");
    ui.newCreate.disabled = false;
    ui.newPeople.replaceChildren(el("li", "muted small", "Loading\u2026"));
    ui.newPeopleEmpty.hidden = true;
    T.openSheet(ui.newDialog);
    socket.timeout(8000).emit("dm_contacts", (err, res) => {
      if (err || !res.ok) { ui.newPeople.replaceChildren(el("li", "muted small", "Couldn't load the guest list.")); return; }
      pickList(ui.newPeople, res.users);
      ui.newPeopleEmpty.hidden = res.users.length > 0;
    });
  });
  ui.newCancel.addEventListener("click", () => ui.newDialog.close());
  ui.newForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const name = ui.newName.value.trim();
    if (!name) { showErr(ui.newError, ERR.bad_name); ui.newName.focus(); return; }
    ui.newCreate.disabled = true;
    socket.timeout(8000).emit("g_create", { name, emoji: ui.newEmoji.value.trim(), uids: picked(ui.newPeople) }, (err, res) => {
      ui.newCreate.disabled = false;
      if (err) { showErr(ui.newError, "Couldn't create the group. Check your connection."); return; }
      if (!res.ok) { showErr(ui.newError, errText(res.error, "Couldn't create the group.")); return; }
      ui.newDialog.close();
      openGroup(res.group);
      const failed = Object.keys(res.errors || {}).length;
      if (failed) T.showStatus(failed === 1 ? "One invite couldn't be sent." : failed + " invites couldn't be sent.", 3500);
      refreshList();
    });
  });

  // ---------- group info ----------
  function renderInfo(res) {
    const g = res.group;
    infoMembers = res.members;
    ui.infoTitle.textContent = (g.emoji ? g.emoji + " " : "") + g.name;
    ui.infoSub.textContent = membersText(g.members) + (g.owner ? " \u00B7 you're the owner" : "");
    ui.ownerEdit.hidden = !g.owner;
    ui.deleteBtn.hidden = !g.owner;
    if (g.owner && document.activeElement !== ui.editName && document.activeElement !== ui.editEmoji) {
      ui.editName.value = g.name;
      ui.editEmoji.value = g.emoji;
    }
    ui.mute.checked = !!g.muted;
    ui.members.replaceChildren(...res.members.map((m) => {
      const li = el("li");
      const row = el("div", "person");
      const av = el("span", "avatar big", T.initials(m.name));
      av.style.setProperty("background", T.colorFor(m.uid));
      row.append(av, el("span", "person-name", m.uid === me() ? m.name + " (you)" : m.name));
      if (m.owner) row.append(el("span", "person-owner", "owner"));
      if (g.owner && m.uid !== me()) {
        const rm = el("button", "btn danger small-btn", "Remove");
        rm.type = "button";
        rm.setAttribute("aria-label", "Remove " + m.name + " from the group");
        rm.addEventListener("click", () => removeMember(m));
        row.append(rm);
      }
      li.appendChild(row);
      return li;
    }));
  }

  function loadInfo() {
    if (!current) return;
    const gid = current.id;
    socket.timeout(8000).emit("g_info", { group: gid }, (err, res) => {
      if (!current || current.id !== gid) return;
      if (err) { showErr(ui.infoError, "Couldn't load the group. Check your connection."); return; }
      if (!res.ok) { ui.info.close(); loadGroup(gid); return; }
      setHeader(res.group);
      renderInfo(res);
    });
  }

  ui.more.addEventListener("click", () => {
    if (!current) return;
    showErr(ui.infoError, "");
    ui.infoTitle.textContent = current.name;
    ui.members.replaceChildren(el("li", "muted small", "Loading\u2026"));
    T.openSheet(ui.info);
    loadInfo();
  });
  ui.infoClose.addEventListener("click", () => ui.info.close());

  ui.mute.addEventListener("change", () => {
    if (!current) return;
    const muted = ui.mute.checked;
    socket.timeout(6000).emit("g_mute", { group: current.id, muted }, (err, res) => {
      if (err || !res.ok) { ui.mute.checked = !muted; showErr(ui.infoError, "Couldn't change that. Try again."); return; }
      setHeader(Object.assign({}, current, { muted }));
      refreshList();
    });
  });

  ui.editSave.addEventListener("click", () => {
    if (!current) return;
    const name = ui.editName.value.trim();
    if (!name) { showErr(ui.infoError, ERR.bad_name); return; }
    ui.editSave.disabled = true;
    socket.timeout(8000).emit("g_rename", { group: current.id, name, emoji: ui.editEmoji.value.trim() }, (err, res) => {
      ui.editSave.disabled = false;
      if (err) { showErr(ui.infoError, "Couldn't save. Check your connection."); return; }
      if (!res.ok) { showErr(ui.infoError, errText(res.error, "Couldn't save.")); return; }
      showErr(ui.infoError, "");
      loadInfo();
    });
  });

  function removeMember(m) {
    if (!current || !window.confirm("Remove " + m.name + " from the group? They'll lose access to it right away.")) return;
    socket.timeout(8000).emit("g_remove", { group: current.id, uid: m.uid }, (err, res) => {
      if (err || !res.ok) { showErr(ui.infoError, errText(res && res.error, "Couldn't remove them.")); return; }
      loadInfo();
    });
  }

  ui.leaveBtn.addEventListener("click", () => {
    if (!current) return;
    const others = infoMembers.filter((m) => m.uid !== me());
    let q = "Leave " + current.name + "? You'll need a new invite to come back.";
    if (!others.length) q = "Leave " + current.name + "? You're the last member, so the group and everything in it will be deleted.";
    else if (current.owner) q += " " + others[0].name + " will become the owner.";
    if (!window.confirm(q)) return;
    socket.timeout(8000).emit("g_leave", { group: current.id }, (err, res) => {
      if (err || !res.ok) { showErr(ui.infoError, "Couldn't leave. Try again."); return; }
      closeGroup();
      T.showStatus("You left the group.", 2500);
    });
  });

  ui.deleteBtn.addEventListener("click", () => {
    if (!current) return;
    if (!window.confirm("Delete " + current.name + " for everyone? All its messages, photos and files are deleted. This can't be undone.")) return;
    socket.timeout(8000).emit("g_delete", { group: current.id }, (err, res) => {
      if (err || !res.ok) { showErr(ui.infoError, errText(res && res.error, "Couldn't delete the group.")); return; }
      closeGroup();
      T.showStatus("Group deleted.", 2500);
    });
  });

  // ---------- invite ----------
  ui.inviteBtn.addEventListener("click", () => {
    if (!current) return;
    if (!T.rulesOk()) { T.showRules(); return; }
    ui.info.close();
    showErr(ui.inviteError, "");
    ui.inviteSend.disabled = true;
    ui.inviteEmpty.hidden = true;
    ui.invitePeople.replaceChildren(el("li", "muted small", "Loading\u2026"));
    T.openSheet(ui.invite);
    const gid = current.id;
    socket.timeout(8000).emit("g_candidates", { group: gid }, (err, res) => {
      if (!current || current.id !== gid) return;
      if (err || !res.ok) { ui.invitePeople.replaceChildren(el("li", "muted small", "Couldn't load the guest list.")); return; }
      pickList(ui.invitePeople, res.users, () => { ui.inviteSend.disabled = picked(ui.invitePeople).length === 0; });
      ui.inviteEmpty.hidden = res.users.length > 0;
    });
  });
  ui.inviteCancel.addEventListener("click", () => ui.invite.close());
  ui.inviteSend.addEventListener("click", () => {
    if (!current) return;
    const uids = picked(ui.invitePeople);
    if (!uids.length) return;
    ui.inviteSend.disabled = true;
    socket.timeout(8000).emit("g_invite", { group: current.id, uids }, (err, res) => {
      ui.inviteSend.disabled = false;
      if (err) { showErr(ui.inviteError, "Couldn't send the invites. Check your connection."); return; }
      if (!res.ok) { showErr(ui.inviteError, errText(res.error, "Couldn't send the invites.")); return; }
      ui.invite.close();
      const failed = Object.keys(res.errors || {}).length;
      T.showStatus(res.invited === 1 ? "Invite sent." : res.invited + " invites sent."
        + (failed ? " " + failed + " couldn't be sent." : ""), 3000);
    });
  });

  // ---------- report ----------
  function report(entry) {
    if (!current) return;
    const ok = window.confirm("Report this message to the admin? They'll see this one message, who sent it and when. Nothing else from this group.");
    if (!ok) return;
    socket.timeout(8000).emit("g_report", { group: current.id, id: entry.data.id }, (err, res) => {
      if (err || !res.ok) T.showStatus(res && T.ERRORS[res.error] ? T.ERRORS[res.error] : "Couldn't report that.", 3000);
      else T.showStatus("Reported to the admin.", 2500);
    });
  }

  // ---------- navigation ----------
  ui.back.addEventListener("click", closeGroup);
  document.addEventListener("tailgate:escape", () => { if (current && !ui.pane.hidden) closeGroup(); });
  document.addEventListener("tailgate:tab", (ev) => {
    if (ev.detail.pane !== "pane-chat") return;
    refreshList();
    if (current) { view.scrollToBottom(); view.maybeMarkSeen(); }
  });

  // ---------- live events (only ever sent to the group's own room) ----------
  socket.on("hello", () => {
    refreshList();
    if (current) loadGroup(current.id);   // reconnect: catch up (and re-check membership)
  });

  socket.on("g_message", (m) => {
    const mine = m.author === me();
    if (isOpen(m.group)) {
      view.clearTyper(m.author);
      view.add(m, { forceScroll: mine, live: true });
    }
    const g = groups.get(m.group);
    if (!g) { refreshList(); return; }
    g.data.last = { id: m.id, author: m.author, kind: m.kind, body: m.body.slice(0, 120), created_at: m.created_at, expires_at: m.expires_at };
    g.data.unread = g.data.unread || (!mine && m.kind !== "system" && !openAndVisible(m.group));
    fillRow(g);
    ui.list.prepend(g.li);
    renderBadge();
  });
  socket.on("g_removed", (p) => {
    if (isOpen(p.group)) view.remove(p.ids, true);
    refreshList();
  });
  socket.on("g_reactions", (p) => { if (isOpen(p.group)) view.setReactions(p.id, p.reactions); });
  socket.on("g_votes", (p) => { if (isOpen(p.group)) view.setVotes(p.id, p.votes); });
  socket.on("g_message_data", (p) => { if (isOpen(p.group)) view.setData(p.id, p.data); });
  socket.on("g_viewonce_opened", (p) => { if (isOpen(p.group)) view.setOpened(p.id, p.opened); });
  socket.on("g_typing", (t) => { if (isOpen(t.group)) view.setTyper(t.uid, t.name); });
  socket.on("g_seen", (s) => {
    if (s.uid === me()) { setUnread(s.group, false); return; }   // read on another of my devices
    if (isOpen(s.group)) { view.seenBy.set(s.uid, s.id); view.renderSeen(); }
  });
  // name, emoji or members changed: refetch what's on screen
  socket.on("g_changed", (p) => {
    if (isOpen(p.group)) {
      if (ui.info.open) loadInfo();
      else socket.emit("g_info", { group: p.group }, (res) => { if (res && res.ok && isOpen(p.group)) setHeader(res.group); });
    }
    refreshList();
  });
  // left, removed, or the group was deleted: out at once
  socket.on("g_gone", (p) => {
    const g = groups.get(p.group);
    const name = (isOpen(p.group) && current.name) || (g && g.data.name) || "the group";
    if (g) { g.li.remove(); groups.delete(p.group); }
    if (isOpen(p.group)) {
      closeGroup();
      if (p.reason === "removed") T.showStatus("You're no longer in " + name + ".", 3500);
      else if (p.reason === "deleted") T.showStatus(name + " was deleted.", 3500);
    }
    refreshList();
  });
  socket.on("g_invites_changed", refreshList);

  document.addEventListener("tailgate:user", () => {
    for (const g of groups.values()) fillRow(g);
  });

  document.addEventListener("tailgate:tick", (ev) => {
    const t = ev.detail.now;
    let stale = false;
    for (const g of groups.values()) {
      const l = g.data.last;
      if (!l) continue;
      if (l.expires_at <= t) { g.data.last = null; fillRow(g); stale = true; }   // burned out
      else T.applyEmber(g.li, g.label, l.created_at, l.expires_at, t);
    }
    if (stale) refreshList();
  });
})();
