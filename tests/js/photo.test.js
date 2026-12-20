// Phase E3: the phone-side photo pipeline, run in a real browser (Chromium
// through Playwright, which the dev environment has). The fixture is a
// 3000x1000 JPEG with EXIF orientation 6, camera make/model and GPS.
// Skipped when Playwright isn't installed.
// Run from the repo root:  node --test tests/js/photo.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

let chromium = null;
try { ({ chromium } = require("playwright")); } catch (_e) { /* skipped below */ }
const SRC = fs.readFileSync(path.join(__dirname, "../../tailgate/static/js/media-prep.js"), "utf8");
const PHOTO = fs.readFileSync(path.join(__dirname, "fixtures/photo_gps.jpg"));

test("photo pipeline: EXIF/GPS gone, orientation applied, size capped (main thread and Worker)", { skip: !chromium && "playwright not installed" }, async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    await page.setContent("<!doctype html><title>t</title>");
    await page.addScriptTag({ content: SRC });
    const run = async (inWorker) => page.evaluate(async ([b64, src, inWorker]) => {
      const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      const file = new File([bytes], "IMG_0001.jpg", { type: "image/jpeg" });
      let r;
      if (inWorker) {
        const code = src + "\nself.onmessage = async (e) => { try { const r = await self.OrbitMedia.preparePhoto(e.data); self.postMessage({ ok: true, r }); } catch (err) { self.postMessage({ ok: false, err: String(err) }); } };";
        const w = new Worker(URL.createObjectURL(new Blob([code], { type: "text/javascript" })));
        const res = await new Promise((ok) => { w.onmessage = (e) => ok(e.data); w.postMessage(file); });
        if (!res.ok) throw new Error(res.err);
        r = res.r;
      } else {
        r = await window.OrbitMedia.preparePhoto(file);
      }
      const out = new Uint8Array(await r.blob.arrayBuffer());
      const text = String.fromCharCode(...out.subarray(0, Math.min(out.length, 200000)));
      return {
        type: r.blob.type, width: r.width, height: r.height, size: out.length,
        jpeg: out[0] === 0xFF && out[1] === 0xD8 && out[2] === 0xFF,
        exif: text.includes("Exif") || text.includes("GPS") || text.includes("iPhone Test") || text.includes("AppleTest"),
        meta: window.OrbitMedia.jpegMetadata(out),
        thumb: r.thumb ? { size: r.thumb.length, jpeg: r.thumb[0] === 0xFF && r.thumb[1] === 0xD8 } : null,
      };
    }, [PHOTO.toString("base64"), SRC, inWorker]);
    for (const inWorker of [false, true]) {
      const r = await run(inWorker);
      const where = inWorker ? "worker" : "main thread";
      assert.equal(r.type, "image/jpeg", where);
      assert.ok(r.jpeg, where + ": output is a JPEG");
      assert.equal(r.exif, false, where + ": no EXIF/GPS/camera strings in the output");
      assert.equal(r.meta, false, where + ": no APP1/XMP segment");
      // orientation 6 = rotated 90 degrees: 3000x1000 becomes portrait, capped at 2560
      assert.deepEqual([r.width, r.height], [853, 2560], where + ": orientation applied and long edge capped");
      assert.ok(r.thumb && r.thumb.jpeg && r.thumb.size <= 4096, where + ": thumbnail <= 4 KB: " + JSON.stringify(r.thumb));
    }
    // something that isn't an image is refused with a clear message
    const refused = await page.evaluate(async () => {
      try { await window.OrbitMedia.preparePhoto(new File([new TextEncoder().encode("not an image")], "x.jpg")); return null; } catch (e) { return e.userMessage || String(e); }
    });
    assert.match(refused, /can't be sent/);
    // the input really did carry EXIF/GPS (so the test means something)
    assert.ok(PHOTO.includes("iPhone Test") && PHOTO.includes("Exif"));
    // sniffing
    const sniffed = await page.evaluate(() => {
      const M = window.OrbitMedia, b = (a) => Uint8Array.from(a);
      return [
        M.sniff(b([0xFF, 0xD8, 0xFF, 0xE0])), M.sniff(b([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])),
        M.sniff(new TextEncoder().encode("<svg xmlns='http://www.w3.org/2000/svg'>")), M.sniff(new TextEncoder().encode("<!doctype html>")),
        M.sniff(b([0, 0, 0, 24, 0x66, 0x74, 0x79, 0x70, 0x71, 0x74, 0x20, 0x20])), M.inlineAs("image/svg+xml", "image"), M.inlineAs("image/png", "image"),
      ];
    });
    assert.deepEqual(sniffed, ["image/jpeg", "image/png", null, null, "video/quicktime", false, true]);
  } finally {
    await browser.close();
  }
});
