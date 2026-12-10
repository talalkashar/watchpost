import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

// Run the dashboard stage with a stand-in globe module, so the test controls how the globe load behaves.
const STATIC = fileURLToPath(new URL("../static/", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "watchpost-stage-"));
for (const name of ["hero-stage.js", "graph-galaxy.js"]) copyFileSync(join(STATIC, name), join(dir, name));
writeFileSync(join(dir, "package.json"), '{"type": "module"}');
writeFileSync(join(dir, "orbit.js"), "export const createOrbit = (...args) => globalThis.orbitLoad(...args);\n");

const listeners = () => ({ addEventListener() {}, removeEventListener() {} });
globalThis.window = globalThis;
globalThis.matchMedia = () => ({ matches: false, ...listeners() });
globalThis.ResizeObserver = class { observe() {} disconnect() {} };
globalThis.IntersectionObserver = class { observe() {} disconnect() {} };
globalThis.document = { hidden: false, ...listeners(),
  createElement: () => ({ getContext: () => ({ getExtension: () => null }) }) };
const { createStage } = await import(pathToFileURL(join(dir, "hero-stage.js")).href);

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const pulse = { hq: { name: "HQ", lat: 0, lon: 0 }, arcs: [], graph: { nodes: [], edges: [] }, latest: null };
const fakeOrbit = () => ({ data() {}, highlight() {}, fit() {}, zoomBy() {}, state() {}, fly() {}, dispose() {} });

function mount(withData = true) {
  const box = { ...listeners(), replaceChildren() {}, querySelector: () => null };
  const root = { dataset: {}, ...listeners(), querySelector: () => box,
    getBoundingClientRect: () => ({ width: 400, height: 300 }) };
  const stage = createStage(root, { stallMs: 400 });
  if (withData) stage.data(pulse);
  return { root, stage };
}

test("a globe load that stops making progress falls back to the flat map", async () => {
  let aborted = false;
  globalThis.orbitLoad = (_stage, _gl, { signal }) => new Promise((_, reject) => {
    signal.addEventListener("abort", () => { aborted = true; reject(signal.reason); });
  });
  const { root, stage } = mount();
  await sleep(150);
  assert.equal(root.dataset.render, "loading");  // the stage stays dark while the globe is still expected
  await sleep(450);
  assert.equal(root.dataset.render, "flat");
  assert.equal(root.dataset.failed, "true");
  assert.ok(aborted, "the stalled load is cancelled");
  stage.dispose();
});

test("a slow globe load that keeps making progress still ends on the globe", async () => {
  globalThis.orbitLoad = async (_stage, _gl, { progress }) => {
    for (let i = 0; i < 4; i++) { await sleep(250); progress(); }  // 1 s in total, each step under the limit
    return fakeOrbit();
  };
  const { root, stage } = mount();
  const seen = new Set();
  for (let t = 0; t < 1800; t += 50) { seen.add(root.dataset.render); await sleep(50); }
  assert.equal(root.dataset.render, "globe");
  assert.ok(!seen.has("flat"), "the flat map never shows");
  assert.equal(root.dataset.failed, undefined);
  stage.dispose();
});

test("progress after the globe is ready does not start a fallback", async () => {
  let report;
  globalThis.orbitLoad = async (_stage, _gl, { progress }) => { report = progress; return fakeOrbit(); };
  const { root, stage } = mount();
  await sleep(450);
  assert.equal(root.dataset.render, "globe");
  report();  // later detail images report progress too
  await sleep(600);
  assert.equal(root.dataset.render, "globe");
  stage.dispose();
});

test("the globe can render while the investigation data is pending", async () => {
  globalThis.orbitLoad = async () => fakeOrbit();
  const { root, stage } = mount(false);
  await sleep(50);
  assert.equal(root.dataset.render, "globe");
  stage.data(pulse);
  assert.equal(root.dataset.render, "globe");
  stage.dispose();
});
