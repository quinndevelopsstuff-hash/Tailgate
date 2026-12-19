// Tailgate "+" menu: Camera, Attach file, Poll, Plan, Short fuse, Dice & coin
// (View once, Voice message and Doodle come in a later part and stay hidden).
// Works for whichever chat view's "+" was tapped: the group chat or the open
// DM. Everything is checked again on the server; for DMs that includes the
// participant check on every event and upload.
// User text only ever goes through textContent / input values.
(() => {
  "use strict";
  const T = window.Tailgate;
  if (!T || !T.uploads) return;
  const { el } = T;
  const $ = (id) => document.getElementById(id);

  const menu = $("plus-menu");
  const backdrop = $("plus-backdrop");
  const attachInput = $("attach-input");
  const cameraInput = $("camera-input");
  let menuView = null;      // the chat view whose "+" opened the menu
  let lastView = null;      // ... kept for the sheet that menu item opens
  const items = () => [...menu.querySelectorAll("[role=menuitem]")].filter((b) => !b.hidden);

  // ---------- the menu ----------
  function openMenu(v) {
    if (!T.rulesOk()) { T.showRules(); return; }
    T.closeMenu();
    menuView = v;
    lastView = v;
    const btn = v.o.plusBtn;
    menu.hidden = false;
    backdrop.hidden = false;
    // slide up from the button: anchored to its top-left corner
    const r = btn.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.visualViewport ? window.visualViewport.height : window.innerHeight;
    const left = Math.max(8, Math.min(r.left, vw - menu.offsetWidth - 8));
    menu.style.setProperty("left", left + "px");
    menu.style.setProperty("bottom", Math.max(8, vh - r.top + 8) + "px");
    menu.style.setProperty("max-height", Math.max(160, r.top - 70) + "px");
    btn.setAttribute("aria-expanded", "true");
    requestAnimationFrame(() => menu.classList.add("open"));
    const first = items()[0];
    if (first) first.focus({ preventScroll: true });
  }
  function closeMenu(returnFocus) {
    if (!menuView) return;
    const btn = menuView.o.plusBtn;
    menu.classList.remove("open");
    menu.hidden = true;
    backdrop.hidden = true;
    btn.setAttribute("aria-expanded", "false");
    menuView = null;
    if (returnFocus) btn.focus({ preventScroll: true });
  }
  backdrop.addEventListener("click", () => closeMenu(true));
  backdrop.addEventListener("touchstart", (ev) => { ev.preventDefault(); closeMenu(true); }, { passive: false });
  menu.addEventListener("keydown", (ev) => {
    const list = items();
    const i = list.indexOf(document.activeElement);
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      const n = list.length;
      list[(i + (ev.key === "ArrowDown" ? 1 : n - 1) + n) % n].focus();
    } else if (ev.key === "Home" || ev.key === "End") {
      ev.preventDefault();
      list[ev.key === "Home" ? 0 : list.length - 1].focus();
    } else if (ev.key === "Tab") {
      closeMenu(false);
    }
  });
  // Escape closes the menu before anything else handles it
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && menuView) { ev.stopImmediatePropagation(); ev.preventDefault(); closeMenu(true); }
  }, true);

  for (const v of T.views) {
    if (!v.o.plusBtn) continue;
    v.o.plusBtn.addEventListener("click", () => (menuView === v ? closeMenu(true) : openMenu(v)));
  }
  document.addEventListener("tailgate:tab", () => closeMenu(false));

  // A sheet opened from the menu: focus returns to "+" when it closes.
  function sheet(dialog) {
    T.openSheet(dialog);
  }
  for (const id of ["poll-sheet", "plan-sheet", "fuse-sheet", "dice-sheet"]) {
    const d = $(id);
    d.addEventListener("close", () => { if (lastView && lastView.o.plusBtn) lastView.o.plusBtn.focus({ preventScroll: true }); });
    d.addEventListener("click", (ev) => { if (ev.target === d) d.close(); });   // tap outside closes
  }

  function pick(handler) {
    return () => { const v = menuView; closeMenu(false); handler(v); };
  }

  // ---------- Camera / Attach file ----------
  let pickFor = null;
  $("plus-camera").addEventListener("click", pick((v) => { pickFor = v; cameraInput.value = ""; cameraInput.click(); }));
  $("plus-file").addEventListener("click", pick((v) => { pickFor = v; attachInput.value = ""; attachInput.click(); }));
  for (const input of [attachInput, cameraInput]) {
    input.addEventListener("change", () => {
      const v = pickFor || T.activeView();
      pickFor = null;
      if (!v || !input.files.length) return;
      // which chat (and which DM) is decided now, not when the upload starts
      const headers = v.o.backend.attachHeaders();
      for (const f of [...input.files]) queue.push({ v, file: f, headers, row: T.uploads.uploadRow(v.o.uploads, f.name || "photo", f.size) });
      input.value = "";
      if (v.o.plusBtn) v.o.plusBtn.focus({ preventScroll: true });
      pump();
    });
  }
  const queue = [];
  let busy = false;
  function pump() {
    if (busy) return;
    const job = queue.shift();
    if (!job) return;
    if (job.row.cancelled) { pump(); return; }
    busy = true;
    upload(job).finally(() => { busy = false; pump(); });
  }
  async function upload({ v, file, headers, row }) {
    v.keepBottom(() => {});
    row.progress(0, "Checking…");
    const pre = await T.uploads.precheck("file", file.size, false);
    if (row.cancelled) return;
    if (!pre.ok) { row.fail(pre.message); return; }
    const res = await T.uploads.send("/api/attach", file,
      Object.assign({ "X-Filename": encodeURIComponent(file.name || "photo") }, headers), row,
      () => row.progress(1, "Saving…"));
    if (res.aborted) return;
    if (!res.ok) { row.fail(res.message); return; }
    row.done();   // the message itself arrives over the socket, like any other
  }

  // ---------- Poll ----------
  const poll = {
    sheet: $("poll-sheet"), form: $("poll-form"), q: $("poll-question"), list: $("poll-options"),
    add: $("poll-add"), multi: $("poll-multi"), error: $("poll-error"), send: $("poll-send"),
  };
  function pollOption(value) {
    const li = el("li", "poll-edit-row");
    const n = poll.list.children.length + 1;
    const input = document.createElement("input");
    input.type = "text"; input.maxLength = 80; input.autocomplete = "off";
    input.value = value || "";
    input.placeholder = "Option " + n;
    input.setAttribute("aria-label", "Option " + n);
    const rm = el("button", "round-btn small");
    rm.type = "button";
    rm.setAttribute("aria-label", "Remove option " + n);
    rm.appendChild(xIcon());
    rm.addEventListener("click", () => {
      if (poll.list.children.length <= 2) return;
      li.remove();
      renumber();
      poll.add.focus();
    });
    li.append(input, rm);
    poll.list.appendChild(li);
    renumber();
    return input;
  }
  function renumber() {
    const rows = [...poll.list.children];
    rows.forEach((li, i) => {
      const input = li.querySelector("input"), rm = li.querySelector("button");
      input.placeholder = "Option " + (i + 1);
      input.setAttribute("aria-label", "Option " + (i + 1));
      rm.setAttribute("aria-label", "Remove option " + (i + 1));
      rm.hidden = rows.length <= 2;
    });
    poll.add.hidden = rows.length >= 6;
  }
  function xIcon() {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("width", "16"); svg.setAttribute("height", "16");
    svg.setAttribute("aria-hidden", "true");
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", "M6 6l12 12M18 6L6 18"); p.setAttribute("stroke", "currentColor");
    p.setAttribute("stroke-width", "2.2"); p.setAttribute("stroke-linecap", "round");
    svg.appendChild(p);
    return svg;
  }
  $("plus-poll").addEventListener("click", pick(() => {
    poll.q.value = "";
    poll.list.replaceChildren();
    pollOption(); pollOption();
    poll.multi.checked = false;
    poll.error.hidden = true;
    sheet(poll.sheet);
  }));
  poll.add.addEventListener("click", () => { if (poll.list.children.length < 6) pollOption().focus(); });
  $("poll-cancel").addEventListener("click", () => poll.sheet.close());
  poll.form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const question = poll.q.value.trim();
    const options = [...poll.list.querySelectorAll("input")].map((i) => i.value.trim()).filter(Boolean);
    let err = "";
    if (!question) err = "Write a question.";
    else if (options.length < 2) err = "Add at least two options.";
    else if (new Set(options.map((o) => o.toLowerCase())).size !== options.length) err = "Each option has to be different.";
    if (err) { poll.error.textContent = err; poll.error.hidden = false; return; }
    poll.send.disabled = true;
    lastView.post({ type: "poll", question, options, multi: poll.multi.checked }, (ok) => {
      poll.send.disabled = false;
      if (ok) poll.sheet.close();
    });
  });

  // ---------- Plan ----------
  const plan = {
    sheet: $("plan-sheet"), form: $("plan-form"), name: $("plan-name"), when: $("plan-when"),
    place: $("plan-place"), error: $("plan-error"), send: $("plan-send"),
  };
  $("plus-plan").addEventListener("click", pick(() => {
    plan.name.value = ""; plan.when.value = ""; plan.place.value = "";
    plan.error.hidden = true;
    sheet(plan.sheet);
  }));
  $("plan-cancel").addEventListener("click", () => plan.sheet.close());
  plan.form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const title = plan.name.value.trim();
    if (!title) { plan.error.textContent = "Say what the plan is."; plan.error.hidden = false; return; }
    const payload = { type: "plan", title };
    if (plan.when.value) payload.when = plan.when.value.slice(0, 16);   // "YYYY-MM-DDTHH:MM"
    if (plan.place.value.trim()) payload.place = plan.place.value.trim();
    plan.send.disabled = true;
    lastView.post(payload, (ok) => {
      plan.send.disabled = false;
      if (ok) plan.sheet.close();
    });
  });

  // ---------- Short fuse ----------
  const fuseSheet = $("fuse-sheet");
  $("plus-fuse").addEventListener("click", pick(() => sheet(fuseSheet)));
  $("fuse-cancel").addEventListener("click", () => fuseSheet.close());
  for (const b of fuseSheet.querySelectorAll("[data-fuse]")) {
    b.addEventListener("click", () => {
      lastView.setFuse(Number(b.dataset.fuse));
      fuseSheet.close();
    });
  }

  // ---------- Dice & coin ----------
  const diceSheet = $("dice-sheet");
  $("plus-dice").addEventListener("click", pick(() => sheet(diceSheet)));
  $("dice-cancel").addEventListener("click", () => diceSheet.close());
  for (const b of diceSheet.querySelectorAll("[data-dice]")) {
    b.addEventListener("click", () => {
      // the server rolls (secrets module); we only send which dice
      lastView.post({ type: "dice", dice: b.dataset.dice }, (ok) => { if (ok) diceSheet.close(); });
    });
  }
})();
