// Tailgate Stories tab: rings, posting, and the full-screen viewer.
// Phase E4: stories are end-to-end encrypted and shared with an audience
// the poster picks (shared.js); the viewer decrypts them on the phone.
// All user text goes through textContent; nothing user-supplied reaches innerHTML.
(() => {
  "use strict";
  const T = window.Tailgate, S = window.OrbitShared, A = window.OrbitAttach;
  if (!T || !T.uploads || !S || !A) return;
  const { socket, el } = T;
  const $ = (id) => document.getElementById(id);

  const PHOTO_MS = 5000;
  const HOUR = 3600 * 1000, MIN = 60 * 1000;

  const ui = {
    rings: $("stories-rings"), uploads: $("stories-uploads"), empty: $("stories-empty"),
    limits: $("stories-limits"), input: $("stories-input"),
    viewer: $("story-viewer"), bars: $("sv-bars"), avatar: $("sv-avatar"), name: $("sv-name"), time: $("sv-time"),
    close: $("sv-close"), stage: $("sv-stage"), img: $("sv-img"), video: $("sv-video"), loading: $("sv-loading"),
    views: $("sv-views"), viewsCount: $("sv-views-count"), del: $("sv-delete"),
    viewers: $("sv-viewers"), viewersList: $("sv-viewers-list"),
  };

  const stories = new Map();   // id -> story payload (+ seen, views)
  let limits = null;
  const me = () => (T.state.me ? T.state.me.uid : null);

  // ---------- grouping + rings ----------
  function groups() {
    const by = new Map();
    for (const s of stories.values()) {
      if (!by.has(s.owner)) by.set(s.owner, []);
      by.get(s.owner).push(s);
    }
    const list = [];
    for (const [owner, items] of by) {
      items.sort((a, b) => a.created_at - b.created_at || a.id - b.id);
      list.push({
        owner, name: items[items.length - 1].owner_name, items,
        unseen: items.some((s) => !s.seen), latest: items[items.length - 1].created_at,
      });
    }
    // mine first, then unseen, then most recent
    list.sort((a, b) =>
      (b.owner === me()) - (a.owner === me()) || b.unseen - a.unseen || b.latest - a.latest);
    return list;
  }

  function renderRings() {
    ui.rings.replaceChildren();
    const add = ringButton("add", "Add", null);
    add.addEventListener("click", pickMedia);
    ui.rings.appendChild(add);
    const gs = groups();
    gs.forEach((g, i) => {
      const label = g.owner === me() ? "You" : g.name;
      const b = ringButton(g.unseen ? "unseen" : "seen", label, g);
      b.addEventListener("click", () => openViewer(i));
      ui.rings.appendChild(b);
    });
    ui.empty.hidden = gs.length > 0;
  }

  function ringButton(kind, label, g) {
    const b = el("button", "ring " + kind);
    b.type = "button";
    b.setAttribute("role", "listitem");
    const circle = el("span", "ring-circle");
    if (g) {
      const av = el("span", "avatar ring-avatar", T.initials(g.name));
      av.style.setProperty("background", T.colorFor(g.owner));
      circle.appendChild(av);
      b.setAttribute("aria-label", label + (g.unseen ? ", new story" : ", seen"));
    } else {
      circle.appendChild(el("span", "ring-plus", "+"));
      b.setAttribute("aria-label", "Add to your story");
    }
    b.append(circle, el("span", "ring-label", label));
    return b;
  }

  function renderLimits() {
    if (!limits) return;
    const parts = [];
    if (!limits.enabled) parts.push("Uploads are off on the server.");
    else {
      parts.push("Story storage " + T.usedText(limits.stories_used, limits.stories_quota));
      parts.push("Videos today " + limits.videos_today + " / " + limits.videos_per_day);
      parts.push("videos up to " + limits.video_max_seconds + "s");
    }
    ui.limits.textContent = parts.join(" \u00B7 ");
  }

  function load() {
    socket.emit("stories_state", (res) => {
      if (!res || !res.ok) return;
      const fresh = new Set(res.stories.map((s) => s.id));
      for (const old of stories.values()) if (!fresh.has(old.id)) S.release("story", old);
      stories.clear();
      for (const s of res.stories) stories.set(s.id, s);
      limits = res.limits;
      renderRings();
      renderLimits();
      if (viewer.open) resyncViewer();
    });
  }

  // ---------- upload ----------
  function pickMedia() {
    if (!T.rulesOk()) { T.showRules(); return; }
    ui.input.click();
  }
  ui.input.addEventListener("change", () => {
    const f = ui.input.files[0];
    ui.input.value = "";
    if (f) uploadStory(f);
  });

  async function uploadStory(file) {
    if (!limits) { T.showStatus("Still loading. Try again in a moment.", 2500); return; }
    // who sees it: the poster must pick (nothing preselected the first time)
    const audience = await S.pickAudience("story");
    if (!audience) return;
    const row = T.uploads.uploadRow(ui.uploads, file.name || "story", file.size);
    row.progress(0, "Preparing\u2026");
    let prep;
    try { prep = await A.prepare("auto", file); }
    catch (e) { row.fail((e && e.userMessage) || "couldn't prepare it"); return; }
    if (row.cancelled) return;
    const f = prep.fields;
    if (f.type !== "photo" && f.type !== "video") { row.fail("stories are photos or videos"); return; }
    if (f.type === "video") {
      // the length is checked here (the server can't see it); count and size there too
      if (!Number.isInteger(f.duration_ms) || f.duration_ms > limits.video_max_seconds * 1000 + 250) {
        row.fail("videos can be at most " + limits.video_max_seconds + " seconds"); return;
      }
      if (limits.videos_today >= limits.videos_per_day) {
        row.fail("you've posted " + limits.videos_per_day + " videos in the last 24 hours"); return;
      }
    }
    if (prep.blob.size > limits.story_max) { row.fail("too big (max " + T.fmtSize(limits.story_max) + ")"); return; }
    const res = await S.post("story", prep, audience, row, limits);
    if (res.cancelled) return;
    if (!res.ok) { row.fail(res.message); return; }
    row.done();
    const s = res.item;
    if (s) { s.seen = true; s.views = s.views || 0; stories.set(s.id, s); renderRings(); }
    if (res.limits) { limits = res.limits; renderLimits(); }
    if (res.stale && res.stale.length) {
      T.showStatus(res.stale.length === 1 ? "One person won't see it until their phone is back online."
        : res.stale.length + " people won't see it until their phones are back online.", 4000);
    }
  }

  // ---------- viewer ----------
  const viewer = {
    open: false, order: [], g: 0, i: 0, story: null,
    start: 0, elapsed: 0, duration: PHOTO_MS, paused: false, ready: false,
    raf: 0, holdTimer: 0, held: false, fills: [], token: 0,
  };

  function openViewer(groupIndex) {
    viewer.order = groups().map((g) => g.owner);
    viewer.g = groupIndex;
    const g = currentGroup();
    if (!g) return;
    const firstUnseen = g.items.findIndex((s) => !s.seen);
    viewer.i = firstUnseen >= 0 ? firstUnseen : 0;
    viewer.open = true;
    ui.viewer.hidden = false;
    document.body.classList.add("viewing");
    show();
  }

  function closeViewer() {
    if (!viewer.open) return;
    viewer.open = false;
    viewer.token++;
    cancelAnimationFrame(viewer.raf);
    ui.video.pause();
    ui.video.removeAttribute("src");
    ui.video.load();
    ui.img.removeAttribute("src");
    ui.viewers.hidden = true;
    ui.viewer.hidden = true;
    // decrypted copies don't outlive the viewer
    for (const st of stories.values()) S.release("story", st);
    document.body.classList.remove("viewing");
    renderRings();
  }

  function currentGroup() {
    const owner = viewer.order[viewer.g];
    if (owner === undefined) return null;
    const items = [...stories.values()].filter((s) => s.owner === owner)
      .sort((a, b) => a.created_at - b.created_at || a.id - b.id);
    return items.length ? { owner, items } : null;
  }

  function show() {
    const g = currentGroup();
    if (!g) { nextGroup(); return; }
    if (viewer.i >= g.items.length) viewer.i = g.items.length - 1;
    const s = g.items[viewer.i];
    viewer.story = s;
    const token = ++viewer.token;

    // progress bars: one per story in this person's group
    ui.bars.replaceChildren();
    viewer.fills = g.items.map((_, k) => {
      const bar = el("span", "sv-bar");
      const fill = el("span", "sv-fill");
      fill.style.setProperty("width", k < viewer.i ? "100%" : "0%");
      bar.appendChild(fill);
      ui.bars.appendChild(bar);
      return fill;
    });

    const mine = s.owner === me();
    ui.name.textContent = mine ? "You" : s.owner_name;
    ui.avatar.textContent = T.initials(s.owner_name);
    ui.avatar.style.setProperty("background", T.colorFor(s.owner));
    ui.time.textContent = ago(s.created_at);
    ui.views.hidden = !mine;
    ui.viewsCount.textContent = String(s.views || 0);
    ui.del.hidden = !(mine || (T.state.me && T.state.me.is_admin));
    ui.viewers.hidden = true;

    viewer.elapsed = 0;
    viewer.paused = false;
    viewer.ready = false;
    cancelAnimationFrame(viewer.raf);
    ui.loading.hidden = false;
    ui.loading.textContent = "Loading…";
    ui.img.hidden = true;
    ui.img.removeAttribute("src");
    ui.video.pause();
    ui.video.hidden = true;
    ui.video.removeAttribute("src");
    viewer.duration = s.kind === "video" ? 15000 : PHOTO_MS;
    S.openItem("story", s, limits).then(async (o) => {
      if (token !== viewer.token) return;
      if (!o.ok) { cantShow(token, S.failText(o.reason)); return; }
      let r;
      try { r = await S.fetchItem("story", s, o.plain); }
      catch (e) { if (token === viewer.token) cantShow(token, (e && e.userMessage) || "Couldn't load this story."); return; }
      if (token !== viewer.token) return;
      if (!r.inline) { cantShow(token, "Couldn't decrypt this"); return; }
      if (o.plain.type === "video") {
        ui.video.hidden = false;
        ui.video.muted = false;
        ui.video.src = r.url;
        viewer.duration = o.plain.duration_ms || 15000;
        const p = ui.video.play();
        if (p && p.catch) {
          p.catch(() => {
            if (token !== viewer.token) return;
            // autoplay with sound refused: play muted rather than stall
            ui.video.muted = true;
            ui.video.play().catch(() => {});
          });
        }
      } else {
        ui.img.hidden = false;
        viewer.duration = PHOTO_MS;
        ui.img.src = r.url;
        if (ui.img.complete && ui.img.naturalWidth) mediaReady(token);
      }
    });

    markSeen(s);
  }

  function mediaReady(token) {
    if (token !== viewer.token || viewer.ready) return;
    viewer.ready = true;
    ui.loading.hidden = true;
    viewer.start = performance.now();
    loop();
  }
  ui.img.addEventListener("load", () => mediaReady(viewer.token));
  ui.video.addEventListener("playing", () => mediaReady(viewer.token));
  ui.video.addEventListener("ended", () => { if (viewer.open) next(); });
  function cantShow(token, text) {
    if (!viewer.open || token !== viewer.token) return;
    ui.loading.hidden = false;
    ui.loading.textContent = text;
    setTimeout(() => { if (token === viewer.token) next(); }, 1800);
  }
  const onMediaError = () => {
    if (!viewer.open || !viewer.story) return;
    cantShow(viewer.token, "Couldn't load this story.");
  };
  ui.img.addEventListener("error", () => { if (ui.img.getAttribute("src")) onMediaError(); });
  ui.video.addEventListener("error", () => { if (ui.video.getAttribute("src")) onMediaError(); });

  function loop() {
    cancelAnimationFrame(viewer.raf);
    const step = () => {
      if (!viewer.open) return;
      let frac;
      if (viewer.story && viewer.story.kind === "video") {
        const d = ui.video.duration;
        frac = d && isFinite(d) ? ui.video.currentTime / d : 0;
      } else {
        const t = viewer.paused ? viewer.elapsed : viewer.elapsed + (performance.now() - viewer.start);
        frac = t / viewer.duration;
        if (frac >= 1) { next(); return; }
      }
      const fill = viewer.fills[viewer.i];
      if (fill) fill.style.setProperty("width", (Math.min(1, frac) * 100).toFixed(2) + "%");
      viewer.raf = requestAnimationFrame(step);
    };
    viewer.raf = requestAnimationFrame(step);
  }

  function pause() {
    if (viewer.paused) return;
    viewer.paused = true;
    if (viewer.ready) viewer.elapsed += performance.now() - viewer.start;
    if (viewer.story && viewer.story.kind === "video") ui.video.pause();
  }
  function resume() {
    if (!viewer.paused) return;
    viewer.paused = false;
    viewer.start = performance.now();
    if (viewer.story && viewer.story.kind === "video") ui.video.play().catch(() => {});
  }

  function next() {
    const g = currentGroup();
    if (g && viewer.i < g.items.length - 1) { viewer.i++; show(); return; }
    nextGroup();
  }
  function nextGroup() {
    viewer.g++;
    while (viewer.g < viewer.order.length && !currentGroup()) viewer.g++;
    if (viewer.g >= viewer.order.length) { closeViewer(); return; }
    const g = currentGroup();
    const firstUnseen = g.items.findIndex((s) => !s.seen);
    viewer.i = firstUnseen >= 0 ? firstUnseen : 0;
    show();
  }
  function prev() {
    if (viewer.i > 0) { viewer.i--; show(); return; }
    let k = viewer.g - 1;
    while (k >= 0) {
      viewer.g = k;
      const g = currentGroup();
      if (g) { viewer.i = g.items.length - 1; show(); return; }
      k--;
    }
    // already at the very first story: restart it
    show();
  }

  function resyncViewer() {
    // stories changed under us (expired or deleted): keep going if we can
    if (!viewer.story || stories.has(viewer.story.id)) return;
    const g = currentGroup();
    if (g) { if (viewer.i >= g.items.length) viewer.i = g.items.length - 1; show(); }
    else nextGroup();
  }

  function markSeen(s) {
    if (s.seen) return;
    s.seen = true;
    socket.emit("story_view", { id: s.id });
  }

  // taps: left third = back, the rest = forward; press and hold pauses
  ui.stage.addEventListener("pointerdown", (ev) => {
    if (!viewer.open) return;
    viewer.held = false;
    clearTimeout(viewer.holdTimer);
    viewer.holdTimer = setTimeout(() => { viewer.held = true; pause(); }, 220);
    ev.preventDefault();
  });
  const endPress = (ev, tap) => {
    clearTimeout(viewer.holdTimer);
    if (!viewer.open) return;
    if (viewer.held) { viewer.held = false; if (ui.viewers.hidden) resume(); return; }
    if (!tap) return;
    if (!ui.viewers.hidden) { ui.viewers.hidden = true; resume(); return; }
    const r = ui.stage.getBoundingClientRect();
    if (ev.clientX - r.left < r.width / 3) prev(); else next();
  };
  ui.stage.addEventListener("pointerup", (ev) => endPress(ev, true));
  ui.stage.addEventListener("pointercancel", (ev) => endPress(ev, false));
  ui.stage.addEventListener("contextmenu", (ev) => ev.preventDefault());
  ui.close.addEventListener("click", closeViewer);

  window.addEventListener("keydown", (ev) => {
    if (!viewer.open) return;
    if (ev.key === "Escape") { ev.stopImmediatePropagation(); ev.preventDefault(); closeViewer(); }
    else if (ev.key === "ArrowRight") { ev.preventDefault(); next(); }
    else if (ev.key === "ArrowLeft") { ev.preventDefault(); prev(); }
  }, true);

  // poster only: who viewed
  ui.views.addEventListener("click", () => {
    const s = viewer.story;
    if (!s) return;
    if (!ui.viewers.hidden) { ui.viewers.hidden = true; resume(); return; }
    pause();
    ui.viewersList.replaceChildren(el("li", "muted", "Loading…"));
    ui.viewers.hidden = false;
    socket.emit("story_viewers", { id: s.id }, (res) => {
      if (viewer.story !== s) return;
      ui.viewersList.replaceChildren();
      if (!res || !res.ok) { ui.viewersList.appendChild(el("li", "muted", "Couldn't load viewers.")); return; }
      if (!res.viewers.length) { ui.viewersList.appendChild(el("li", "muted", "No one yet.")); return; }
      for (const v of res.viewers) {
        const li = el("li");
        li.append(el("span", "", v.name), el("span", "muted small", ago(v.at)));
        ui.viewersList.appendChild(li);
      }
    });
  });

  ui.del.addEventListener("click", () => {
    const s = viewer.story;
    if (!s) return;
    pause();
    if (!window.confirm(s.owner === me() ? "Delete this story?" : "Delete " + s.owner_name + "\u2019s story?")) { resume(); return; }
    socket.emit("story_delete", { id: s.id }, (res) => {
      if (!res || !res.ok) { T.showStatus("Couldn't delete that story.", 3000); resume(); return; }
      stories.delete(s.id);
      S.release("story", s);
      resyncViewer();
      renderRings();
      if (s.owner === me()) load();
    });
  });

  function ago(ts) {
    const d = Math.max(0, T.now() - ts);
    if (d < MIN) return "just now";
    if (d < HOUR) return Math.floor(d / MIN) + "m ago";
    return Math.floor(d / HOUR) + "h ago";
  }

  // ---------- live updates ----------
  socket.on("hello", load);
  socket.on("story_added", (s) => {
    s.seen = s.owner === me();
    if (s.seen) s.views = s.views || 0;
    if (!stories.has(s.id)) stories.set(s.id, s);
    renderRings();
    if (s.owner === me()) load();   // refresh my limits
  });
  socket.on("stories_removed", (d) => {
    let mine = false;
    for (const id of d.ids) {
      const s = stories.get(id);
      if (s && s.owner === me()) mine = true;
      if (s) S.release("story", s);
      stories.delete(id);
    }
    if (viewer.open) resyncViewer();
    renderRings();
    if (mine) load();
  });
  socket.on("story_views", (d) => {
    const s = stories.get(d.id);
    if (!s) return;
    s.views = d.views;
    if (viewer.open && viewer.story && viewer.story.id === d.id) ui.viewsCount.textContent = String(d.views);
  });

  document.addEventListener("tailgate:tick", (ev) => {
    const t = ev.detail.now;
    const gone = [...stories.values()].filter((s) => s.expires_at <= t).map((s) => s.id);
    if (gone.length) {
      for (const id of gone) { S.release("story", stories.get(id)); stories.delete(id); }
      if (viewer.open) resyncViewer();
      renderRings();
    }
    if (viewer.open && viewer.story) ui.time.textContent = ago(viewer.story.created_at);
  });
  document.addEventListener("tailgate:tab", (ev) => { if (ev.detail.pane === "pane-stories" && socket.connected) load(); });
})();
