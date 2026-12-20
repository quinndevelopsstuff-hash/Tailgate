// Tailgate "+" menu: Camera, Attach file, View once, Voice message, Poll,
// Plan, Short fuse, Dice & coin, Doodle.
// Works for whichever chat view's "+" was tapped: the group chat or the open
// DM. Everything is checked again on the server; for DMs that includes the
// participant check on every event and upload. Attachments (Phase E3) are
// prepared, encrypted and uploaded as ciphertext by attach.js, then sent as
// an envelope naming the upload; if the phone can't do a step safely, nothing
// is sent.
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
  const viewOnceInput = $("viewonce-input");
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
  $("plus-viewonce").addEventListener("click", pick((v) => { pickFor = v; viewOnceInput.value = ""; viewOnceInput.click(); }));
  for (const input of [attachInput, cameraInput, viewOnceInput]) {
    input.addEventListener("change", () => {
      const v = pickFor || T.activeView();
      pickFor = null;
      if (!v || !input.files.length) return;
      for (const f of [...input.files]) {
        if (input === viewOnceInput) enqueue(v, f, "View-once photo", "viewonce");
        else enqueue(v, f, f.name || "Photo", "auto");
      }
      input.value = "";
      if (v.o.plusBtn) v.o.plusBtn.focus({ preventScroll: true });
    });
  }
  // which chat (and which DM) is decided when it's queued, not when the upload starts
  function enqueue(v, blob, label, kind, extra) {
    const where = v.o.backend.attachWhere();
    const send = v.o.backend.sendAttachment, ready = v.o.backend.attachReady;
    queue.push({ v, file: blob, kind, extra, where, send, ready, row: T.uploads.uploadRow(v.o.uploads, label, blob.size) });
    pump();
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
  // prepare (on the phone) -> encrypt & upload ciphertext -> send the envelope
  const sendError = (err) => T.ERRORS[err] || (err === "no_keys" ? "Someone here can't receive encrypted messages yet." : "Couldn't send it.");
  async function upload({ v, file, kind, extra, where, send, ready, row }) {
    const A = window.OrbitAttach;
    v.keepBottom(() => {});
    if (!A) { row.fail("This phone can't send encrypted attachments, so it wasn't sent."); return; }
    row.progress(0, "Preparing\u2026");
    let prep;
    try { prep = await A.prepare(kind, file, extra); }
    catch (e) { row.fail((e && e.userMessage) || "Couldn't prepare this attachment, so it wasn't sent."); return; }
    if (row.cancelled) return;
    const notReady = await ready();   // everyone here can receive it encrypted, or nothing is uploaded
    if (notReady) { row.fail(sendError(notReady)); if (v.o.onSendError) v.o.onSendError(notReady); return; }
    if (row.cancelled) return;
    let up;
    try {
      up = await A.upload(where, prep.fields.type, prep.blob,
        (f) => row.progress(f, "Encrypting & uploading " + Math.floor(f * 100) + "%"), () => row.cancelled);
    } catch (e) {
      if (!row.cancelled) row.fail((e && e.userMessage) || "Upload failed. Check your connection.");
      return;
    }
    if (row.cancelled) return;   // uploaded but never sent: the server deletes it within the hour
    row.progress(1, "Sending\u2026");
    const res = await send(prep.fields, prep.blob.size, up);
    if (!res || !res.ok) {
      const err = res && res.error;
      row.fail(sendError(err));
      if (v.o.onSendError) v.o.onSendError(err);
      return;
    }
    row.progress(1, "Sent");
    setTimeout(() => row.done(), 900);   // the message itself arrives over the socket, like any other
  }

  // ---------- Voice message ----------
  // Tap to start, then Send or Cancel on the recording bar; or hold the item
  // and let go to send. getUserMedia runs inside that tap/press. Prefers
  // audio/mp4 (AAC, what iOS records), else whatever the browser has.
  const VOICE_MAX_MS = 120 * 1000;
  const VOICE_TYPES = ["audio/mp4;codecs=mp4a.40.2", "audio/mp4", "audio/webm;codecs=opus", "audio/webm"];
  const voiceItem = $("plus-voice");
  let rec = null;   // { v, recorder, stream, chunks, start, timer, bar, time, cancelled }

  function voiceSupported() {
    return !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia && window.MediaRecorder);
  }
  function startVoice(v) {
    if (rec) return;
    if (!voiceSupported()) { T.showStatus("Voice messages need a newer browser.", 3000); return; }
    if (!T.rulesOk()) { T.showRules(); return; }
    rec = { v, chunks: [], cancelled: false, sent: false };
    const mine = rec;
    showVoiceBar(v);
    navigator.mediaDevices.getUserMedia({ audio: true }).then((stream) => {
      if (rec !== mine) { stream.getTracks().forEach((t) => t.stop()); return; }   // cancelled meanwhile
      const type = VOICE_TYPES.find((t) => MediaRecorder.isTypeSupported && MediaRecorder.isTypeSupported(t));
      let recorder;
      try { recorder = type ? new MediaRecorder(stream, { mimeType: type }) : new MediaRecorder(stream); }
      catch (_) { recorder = new MediaRecorder(stream); }
      mine.stream = stream;
      mine.recorder = recorder;
      recorder.addEventListener("dataavailable", (ev) => { if (ev.data && ev.data.size) mine.chunks.push(ev.data); });
      recorder.addEventListener("stop", () => finishVoice(mine));
      recorder.start(1000);
      mine.start = Date.now();
      mine.timer = setInterval(() => tickVoice(mine), 250);
      tickVoice(mine);
      if (mine.stopWhenReady) stopVoice(true);
    }).catch(() => {
      endVoice();
      T.showStatus("Orbit can't use the microphone. Allow it in Settings, then try again.", 4000);
    });
  }
  function tickVoice(r) {
    if (!r.start || !r.time) return;
    const ms = Date.now() - r.start;
    const s = Math.floor(ms / 1000);
    r.time.textContent = Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0") + " / 2:00";
    if (ms >= VOICE_MAX_MS) stopVoice(true);   // 2 minutes: send what we have
  }
  function stopVoice(send) {
    const r = rec;
    if (!r) return;
    r.cancelled = !send;
    if (!r.recorder) {
      if (send) r.stopWhenReady = true; else endVoice();   // still waiting for permission
      return;
    }
    if (r.recorder.state !== "inactive") r.recorder.stop(); else finishVoice(r);
  }
  function finishVoice(r) {
    if (r.sent) return;
    r.sent = true;
    const v = r.v;
    const type = (r.recorder && r.recorder.mimeType) || (r.chunks[0] && r.chunks[0].type) || "audio/mp4";
    const blob = new Blob(r.chunks, { type });
    const tooShort = !r.start || Date.now() - r.start < 700;
    endVoice();
    if (r.cancelled) return;
    if (tooShort || !blob.size) { T.showStatus("Hold on a bit longer to record.", 2500); return; }
    // the length is checked here, on the phone: the server only sees ciphertext
    enqueue(v, blob, "Voice message", "voice", { duration_ms: Math.min(VOICE_MAX_MS, Date.now() - r.start) });
  }
  function endVoice() {
    const r = rec;
    rec = null;
    if (!r) return;
    clearInterval(r.timer);
    if (r.stream) r.stream.getTracks().forEach((t) => t.stop());   // the mic indicator goes off
    if (r.bar) r.v.keepBottom(() => r.bar.remove());
    if (r.v.o.plusBtn) r.v.o.plusBtn.focus({ preventScroll: true });
  }
  function showVoiceBar(v) {
    const bar = el("div", "voice-rec");
    bar.setAttribute("role", "group");
    bar.setAttribute("aria-label", "Recording a voice message");
    const dot = el("span", "rec-dot");
    dot.setAttribute("aria-hidden", "true");
    const time = el("span", "rec-time", "0:00 / 2:00");
    time.setAttribute("role", "timer");
    const cancel = el("button", "btn ghost", "Cancel");
    cancel.type = "button";
    const send = el("button", "btn primary", "Send");
    send.type = "button";
    cancel.addEventListener("click", () => stopVoice(false));
    send.addEventListener("click", () => stopVoice(true));
    bar.append(dot, el("span", "rec-label", "Recording"), time, cancel, send);
    v.keepBottom(() => v.o.composer.parentElement.insertBefore(bar, v.o.composer));
    rec.bar = bar;
    rec.time = time;
    send.focus({ preventScroll: true });
  }
  // Recording starts on the press itself, so getUserMedia runs inside the tap.
  // A tap leaves it recording (Send/Cancel on the bar); holding for 400 ms or
  // more and letting go sends it.
  let pressAt = 0;
  voiceItem.addEventListener("pointerdown", (ev) => {
    if (ev.button > 0) return;
    const v = menuView;
    pressAt = Date.now();
    closeMenu(false);
    startVoice(v);
  });
  document.addEventListener("pointerup", () => {
    if (!pressAt) return;
    const held = Date.now() - pressAt;
    pressAt = 0;
    if (held >= 400 && rec) stopVoice(true);
  }, true);
  document.addEventListener("pointercancel", () => { pressAt = 0; }, true);
  voiceItem.addEventListener("click", () => {
    // keyboard / VoiceOver activation (a pointer press already started it)
    if (rec || !menuView) return;
    const v = menuView;
    closeMenu(false);
    startVoice(v);
  });
  document.addEventListener("tailgate:tab", () => { if (rec) stopVoice(false); });

  // ---------- Doodle ----------
  const doodle = {
    box: $("doodle"), canvas: $("doodle-canvas"), title: $("doodle-title"), send: $("doodle-send"),
    size: $("doodle-size"), undo: $("doodle-undo"), clear: $("doodle-clear"),
  };
  const DOODLE_MAX = 2048;
  const DOODLE_BG = "#1C1C1E";
  const BRUSH = [4, 12];   // CSS px: thin, thick
  let dv = null, strokes = [], cur = null, color = "#F4F4F6", thick = false, scale = 1;
  const ctx = doodle.canvas.getContext("2d");

  function openDoodle(v) {
    if (!T.rulesOk()) { T.showRules(); return; }
    dv = v;
    strokes = [];
    doodle.box.hidden = false;
    document.body.classList.add("doodling");
    sizeCanvas();
    doodle.title.focus({ preventScroll: true });
  }
  function closeDoodle() {
    if (doodle.box.hidden) return false;
    doodle.box.hidden = true;
    document.body.classList.remove("doodling");
    strokes = []; cur = null;
    if (dv && dv.o.plusBtn) dv.o.plusBtn.focus({ preventScroll: true });
    return true;
  }
  function sizeCanvas() {
    const r = doodle.canvas.getBoundingClientRect();
    // device pixels, but never more than 2048 on a side
    scale = Math.min(window.devicePixelRatio || 1, DOODLE_MAX / Math.max(1, r.width), DOODLE_MAX / Math.max(1, r.height));
    doodle.canvas.width = Math.max(1, Math.round(r.width * scale));
    doodle.canvas.height = Math.max(1, Math.round(r.height * scale));
    redraw();
  }
  function redraw() {
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.fillStyle = DOODLE_BG;
    ctx.fillRect(0, 0, doodle.canvas.width, doodle.canvas.height);
    for (const st of strokes) drawStroke(st);
    doodle.undo.disabled = strokes.length === 0;
    doodle.clear.disabled = strokes.length === 0;
    doodle.send.disabled = strokes.length === 0;
  }
  function drawStroke(st) {
    ctx.strokeStyle = st.color;
    ctx.fillStyle = st.color;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.lineWidth = st.width * scale;
    const p = st.points;
    if (p.length === 1) {
      ctx.beginPath(); ctx.arc(p[0][0] * scale, p[0][1] * scale, (st.width * scale) / 2, 0, Math.PI * 2); ctx.fill();
      return;
    }
    ctx.beginPath();
    ctx.moveTo(p[0][0] * scale, p[0][1] * scale);
    for (let i = 1; i < p.length; i++) ctx.lineTo(p[i][0] * scale, p[i][1] * scale);
    ctx.stroke();
  }
  function point(ev) {
    const r = doodle.canvas.getBoundingClientRect();
    return [ev.clientX - r.left, ev.clientY - r.top];
  }
  doodle.canvas.addEventListener("pointerdown", (ev) => {
    if (cur) return;
    ev.preventDefault();
    doodle.canvas.setPointerCapture(ev.pointerId);
    // Apple Pencil: a little pressure goes a long way
    const w = BRUSH[thick ? 1 : 0] * (ev.pointerType === "pen" && ev.pressure ? 0.6 + ev.pressure * 0.8 : 1);
    cur = { id: ev.pointerId, color, width: w, points: [point(ev)] };
    strokes.push(cur);
    redraw();
  });
  doodle.canvas.addEventListener("pointermove", (ev) => {
    if (!cur || ev.pointerId !== cur.id) return;
    const evs = ev.getCoalescedEvents ? ev.getCoalescedEvents() : [ev];
    for (const e of (evs.length ? evs : [ev])) cur.points.push(point(e));
    redraw();
  });
  const endStroke = (ev) => { if (cur && ev.pointerId === cur.id) cur = null; };
  doodle.canvas.addEventListener("pointerup", endStroke);
  doodle.canvas.addEventListener("pointercancel", endStroke);
  for (const b of doodle.box.querySelectorAll(".swatch")) {
    b.style.setProperty("--swatch", b.dataset.color);
    b.addEventListener("click", () => {
      color = b.dataset.color;
      for (const o of doodle.box.querySelectorAll(".swatch")) o.setAttribute("aria-checked", o === b ? "true" : "false");
    });
  }
  doodle.size.addEventListener("click", () => {
    thick = !thick;
    doodle.size.setAttribute("aria-pressed", thick ? "true" : "false");
    doodle.size.setAttribute("aria-label", thick ? "Brush size: thick. Tap for thin" : "Brush size: thin. Tap for thick");
    doodle.size.classList.toggle("thick", thick);
  });
  doodle.undo.addEventListener("click", () => { strokes.pop(); redraw(); });
  doodle.clear.addEventListener("click", () => { strokes = []; redraw(); });
  $("doodle-cancel").addEventListener("click", closeDoodle);
  doodle.send.addEventListener("click", () => {
    if (!strokes.length || !dv) return;
    const v = dv;
    doodle.send.disabled = true;
    doodle.canvas.toBlob((blob) => {
      doodle.send.disabled = false;
      if (!blob) { T.showStatus("Couldn't save the doodle.", 3000); return; }
      closeDoodle();
      // already opaque: the canvas is painted DOODLE_BG under the strokes
      enqueue(v, blob, "Doodle", "doodle", { width: doodle.canvas.width, height: doodle.canvas.height });
    }, "image/png");
  });
  window.addEventListener("resize", () => { if (!doodle.box.hidden && !cur) sizeCanvas(); });
  $("plus-doodle").addEventListener("click", pick((v) => openDoodle(v)));
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && !doodle.box.hidden) { ev.stopImmediatePropagation(); closeDoodle(); }
  }, true);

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
