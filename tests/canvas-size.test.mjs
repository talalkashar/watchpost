import assert from "node:assert/strict";
import test from "node:test";
import { observeCanvasSize } from "../static/canvas-size.js";

test("canvas sizing follows CSS size and display density, caps at 2, and disconnects", () => {
  let densityChanged, resized, disconnected;
  globalThis.window = { devicePixelRatio: 1 };
  globalThis.matchMedia = () => ({
    addEventListener(_, fn) { densityChanged = fn; },
    removeEventListener() { densityChanged = null; },
  });
  globalThis.ResizeObserver = class {
    constructor(fn) { resized = fn; }
    observe() {}
    disconnect() { disconnected = true; }
  };
  const box = { clientWidth: 390, clientHeight: 300 }, calls = [];
  const stop = observeCanvasSize(box, (...size) => calls.push(size));
  window.devicePixelRatio = 3;
  densityChanged();
  box.clientWidth = 1440;
  resized();
  assert.deepEqual(calls, [[390, 300, 1], [390, 300, 2], [1440, 300, 2]]);
  stop();
  assert.ok(disconnected);
  assert.equal(densityChanged, null);
});
