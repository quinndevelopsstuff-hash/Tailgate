// Tailgate Stories tab: rings, upload, and the full-screen viewer.
// All user text goes through textContent; nothing user-supplied reaches innerHTML.
(() => {
  "use strict";
  const T = window.Tailgate;
  if (!T || !T.uploads) return;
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
  const me = () => (T.state.me ? T.state.me.login : null);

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
      if (limits.video_ok) {
        parts.push("Videos today " + limits.videos_today + " / " + limits.videos_per_day);
        parts.push("videos up to " + limits.video_max_seconds + "s");
      } else {
        parts.push("photos only (video support isn't installed on the server)");
      }
    }
    ui.limits.textContent = parts.join(" \u00B7 ");
  }

  function load() {
    socket.emit("stories_state", (res) => {
      if (!res || !res.ok) return;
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
    const video = (file.type || "").startsWith("video/");
    const row = T.uploads.uploadRow(ui.uploads, file.name || (video ? "video" : "photo"), file.size);
    if (video && limits && !limits.video_ok) { row.fail("videos aren't supported on this server"); return; }
    if (limits && file.size > limits.story_max) { row.fail("too big (max " + T.fmtSize(limits.story_max) + ")"); return; }
    row.progress(0, "Checking…");
    const pre = await T.uploads.precheck("story", file.size, video);
    if (row.cancelled) return;
    if (!pre.ok) { row.fail(pre.message); return; }
    const headers = video ? { "X-Media-Kind": "video" } : {};
    const res = await T.uploads.send("/api/stories", file, headers, row,
      () => row.progress(1, video ? "Checking video…" : "Processing…"));
    if (res.aborted) return;
    if (!res.ok) { row.fail(res.message); return; }
    row.done();
    const s = res.body.story;
    if (s) { s.seen = true; s.views = s.views || 0; stories.set(s.id, s); renderRings(); }
    if (res.body.limits) { limits = res.body.limits; renderLimits(); }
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
    const src = "/stories/" + s.id + "/media";

    if (s.kind === "video") {
      ui.img.hidden = true;
      ui.img.removeAttribute("src");
      ui.video.hidden = false;
      ui.video.muted = false;
      ui.video.src = src;
      viewer.duration = s.duration_ms || 15000;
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
      ui.video.pause();
      ui.video.hidden = true;
      ui.video.removeAttribute("src");
      ui.img.hidden = false;
      viewer.duration = PHOTO_MS;
      ui.img.src = src;
      if (ui.img.complete && ui.img.naturalWidth) mediaReady(token);
    }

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
  const onMediaError = () => {
    if (!viewer.open || !viewer.story) return;
    const token = viewer.token;
    ui.loading.hidden = false;
    ui.loading.textContent = "Couldn't load this story.";
    setTimeout(() => { if (token === viewer.token) next(); }, 1500);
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
      for (const id of gone) stories.delete(id);
      if (viewer.open) resyncViewer();
      renderRings();
    }
    if (viewer.open && viewer.story) ui.time.textContent = ago(viewer.story.created_at);
  });
  document.addEventListener("tailgate:tab", (ev) => { if (ev.detail.pane === "pane-stories" && socket.connected) load(); });
})();
