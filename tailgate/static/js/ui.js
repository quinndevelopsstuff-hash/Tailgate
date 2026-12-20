// Orbit Phase E4: the chat header inside a conversation, the glass Menu
// sheet (Settings, What's new, devices, blocked people, "What Orbit can and
// can't see") and the What's new dot.
// The changelog and the about text are shown as text only: every string
// goes through textContent, nothing reaches innerHTML.
(() => {
  "use strict";
  const T = window.Tailgate, C = window.OrbitSharedCore;
  if (!T || !C) return;
  const { el, state } = T;
  const $ = (id) => document.getElementById(id);
  const store = (() => { try { return window.localStorage; } catch (_e) { return { getItem: () => null, setItem: () => {} }; } })();

  // ---------- the header inside an open conversation ----------
  // Only while a DM or group is open: the header row becomes Back, the glass
  // pill and the online avatars (the online pill moves into that row).
  const onlineBtn = $("online-btn"), onlineHome = onlineBtn.parentElement;
  const convos = [{ pane: $("pane-chat"), convo: $("g-convo") }, { pane: $("pane-dms"), convo: $("dm-convo") }];
  function syncHeader() {
    const open = convos.find((c) => !c.pane.hidden && !c.convo.hidden);
    document.body.classList.toggle("in-convo", !!open);
    const slot = open ? open.convo.querySelector(".head-online-slot") : onlineHome;
    if (onlineBtn.parentElement !== slot) slot.appendChild(onlineBtn);
  }
  const mo = new MutationObserver(syncHeader);
  for (const c of convos) {
    mo.observe(c.pane, { attributes: true, attributeFilter: ["hidden"] });
    mo.observe(c.convo, { attributes: true, attributeFilter: ["hidden"] });
  }
  syncHeader();
  // tapping the avatar or name opens the same sheet as the ⋯ button
  $("dm-who").addEventListener("click", () => $("dm-more").click());
  $("g-who").addEventListener("click", () => $("g-more").click());

  // ---------- the Menu sheet ----------
  const sheet = $("settings");
  const screens = new Map([...sheet.querySelectorAll(".ms-screen")].map((s) => [s.dataset.screen, s]));
  let stack = ["main"];
  const latest = () => state.version || Number(sheet.dataset.version) || 0;

  function show(name, dir) {
    for (const [k, s] of screens) {
      const on = k === name;
      s.hidden = !on;
      s.classList.remove("ms-in-right", "ms-in-left");
      if (on && dir) { void s.offsetWidth; s.classList.add(dir === "fwd" ? "ms-in-right" : "ms-in-left"); }
    }
    sheet.scrollTop = 0;
    const h = screens.get(name).querySelector("h2");
    if (h && dir) { h.tabIndex = -1; h.focus({ preventScroll: true }); }
    if (name === "whatsnew") openWhatsNew();
    if (name === "about") loadAbout();
  }
  function go(name) { stack.push(name); show(name, "fwd"); }
  function back() { if (stack.length > 1) { stack.pop(); show(stack[stack.length - 1], "back"); } }
  async function done() {
    if (await T.saveNickname()) sheet.close();
  }

  sheet.addEventListener("click", (ev) => {
    if (ev.target === sheet) { sheet.close(); return; }   // the backdrop
    const t = ev.target.closest("[data-go], [data-back], [data-done], .ms-grab");
    if (!t) return;
    if (t.classList.contains("ms-grab")) sheet.close();
    else if (t.dataset.go) go(t.dataset.go);
    else if (t.hasAttribute("data-back")) back();
    else done();
  });
  sheet.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && stack.length > 1) { ev.preventDefault(); back(); }
  });
  const nick = $("nickname");
  nick.addEventListener("blur", () => { T.saveNickname(); });
  nick.addEventListener("keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); nick.blur(); } });
  sheet.addEventListener("close", () => { stack = ["main"]; show("main"); });

  function paintMe() {
    const me = state.me;
    if (!me) return;
    const av = $("ms-avatar");
    av.textContent = T.initials(me.name);
    av.style.setProperty("background", T.colorFor(me.uid));
    $("ms-name").textContent = me.name;
  }
  // the profile button shows your picture (initials on your colour)
  const meBtn = $("settings-btn");
  function paintButton() {
    const me = state.me;
    if (!me) return;
    let av = meBtn.querySelector(".avatar");
    if (!av) { av = el("span", "avatar me-avatar"); av.setAttribute("aria-hidden", "true"); meBtn.replaceChildren(av); }
    av.textContent = T.initials(me.name);
    av.style.setProperty("background", T.colorFor(me.uid));
  }
  document.addEventListener("tailgate:settings", () => { stack = ["main"]; show("main"); paintMe(); paintDot(); });
  document.addEventListener("tailgate:me", () => { paintMe(); paintButton(); });
  T.socket.on("hello", () => setTimeout(paintButton, 0));

  // ---------- What's new ----------
  const dot = $("ms-new-dot");
  function paintDot() {
    const unseen = C.hasUnseen(latest(), C.lastSeen(store));
    dot.hidden = !unseen;
    $("ms-whatsnew-row").setAttribute("aria-label", "What's new, version " + latest() + (unseen ? ", new" : ""));
    document.body.classList.toggle("has-news", unseen);
  }
  T.socket.on("hello", () => setTimeout(paintDot, 0));   // after app.js has read the version
  paintDot();

  let changelog = null;
  function fetchText(url, json) {
    return fetch(url, { credentials: "same-origin", cache: "no-store", headers: { "X-Tailgate": "1" } })
      .then((r) => { if (!r.ok) throw new Error(String(r.status)); return json ? r.json() : r.text(); });
  }
  function openWhatsNew() {
    const seen = C.lastSeen(store);   // what this device had seen BEFORE opening
    const list = $("whatsnew-list");
    const render = (entries) => {
      list.replaceChildren(...entries.map((e) => {
        const card = el("article", "ms-card wn-card");
        const head = el("div", "wn-head");
        head.appendChild(el("h3", "wn-version", "Version " + e.version));
        if (C.isNew(e.version, seen)) head.appendChild(el("span", "wn-new", "NEW"));
        head.appendChild(el("span", "wn-date", e.date));
        const ul = el("ul", "wn-items");
        for (const it of e.items) ul.appendChild(el("li", "", it));
        card.append(head, ul);
        return card;
      }));
      if (!entries.length) list.replaceChildren(el("p", "muted small", "Nothing here yet."));
    };
    if (changelog) render(changelog);
    else {
      fetchText("/api/changelog", true).then((d) => {
        changelog = Array.isArray(d) ? d.filter((e) => e && Number.isInteger(e.version) && typeof e.date === "string" && Array.isArray(e.items))
          .map((e) => ({ version: e.version, date: e.date, items: e.items.filter((i) => typeof i === "string") })) : [];
        if (!screens.get("whatsnew").hidden) render(changelog);
      }).catch(() => list.replaceChildren(el("p", "muted small", "Couldn't load what's new.")));
    }
    // opening it is seeing it: the dot goes, NEW pills stay until next time
    C.markSeen(store, Math.max(latest(), seen));
    paintDot();
  }

  // ---------- "What Orbit can and can't see" ----------
  // The README's encryption section, served as plain text and drawn as
  // simple markdown: headings, bullets, paragraphs, **bold** and `code`.
  let aboutLoaded = false;
  function inline(parent, text) {
    const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
    let last = 0, m;
    while ((m = re.exec(text))) {
      if (m.index > last) parent.appendChild(document.createTextNode(text.slice(last, m.index)));
      const tok = m[0];
      parent.appendChild(tok[0] === "*" ? el("strong", "", tok.slice(2, -2)) : el("code", "", tok.slice(1, -1)));
      last = m.index + tok.length;
    }
    if (last < text.length) parent.appendChild(document.createTextNode(text.slice(last)));
    return parent;
  }
  function renderMarkdown(text) {
    const out = [];
    let para = [], list = null;
    const flush = () => {
      if (para.length) { out.push(inline(el("p"), para.join(" ").replace(/\[([^\]]+)\]\([^)]*\)/g, "$1"))); para = []; }
      list = null;
    };
    for (const raw of text.split("\n")) {
      const line = raw.replace(/\s+$/, "");
      const h = /^(#{1,6})\s+(.*)$/.exec(line);
      const li = /^\s*(?:[-*]|\d+\.)\s+(.*)$/.exec(line);
      if (!line.trim()) { flush(); continue; }
      if (/^```/.test(line)) { flush(); continue; }
      // a table row: "| first | rest |" -> a labelled line (the header row
      // and the |---| separator are skipped)
      if (/^\s*\|/.test(line)) {
        flush();
        const cells = line.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
        if (cells.every((c) => !c || /^:?-+:?$/.test(c))) continue;
        const [head, ...rest] = cells;
        if (!rest.some(Boolean)) continue;
        const row = el("p", "about-row");
        if (head) { row.appendChild(inline(el("strong"), head)); row.appendChild(document.createTextNode(": ")); }
        inline(row, rest.filter(Boolean).join(" \u00B7 ").replace(/\[([^\]]+)\]\([^)]*\)/g, "$1"));
        out.push(row);
        continue;
      }
      if (h) { flush(); out.push(inline(el(h[1].length <= 2 ? "h3" : "h4", "about-h"), h[2])); continue; }
      if (li) {
        if (para.length) { out.push(inline(el("p"), para.join(" "))); para = []; }
        if (!list) { list = el("ul", "about-list"); out.push(list); }
        list.appendChild(inline(el("li"), li[1].replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")));
        continue;
      }
      if (list && /^\s{2,}/.test(raw)) { inline(list.lastChild, " " + line.trim()); continue; }
      list = null;
      para.push(line.trim());
    }
    flush();
    return out;
  }
  function loadAbout() {
    if (aboutLoaded) return;
    const box = $("about-text");
    fetchText("/api/about-encryption", false).then((t) => {
      aboutLoaded = true;
      box.replaceChildren(...renderMarkdown(t));
    }).catch(() => box.replaceChildren(el("p", "muted small", "Couldn't load it. Try again later.")));
  }

  T.ui = { syncHeader, renderMarkdown };
})();
