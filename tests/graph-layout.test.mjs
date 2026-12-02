import assert from "node:assert/strict";
import test from "node:test";
import { seedLayout, signalChains, stepLayout } from "../static/graph-layout.js";

test("dragged nodes hold their position and transmit spring forces until released", () => {
  const nodes = [{ type: "host", id: 0 }, { type: "alert", id: 1 }];
  const links = [{ type: "evidence", a: nodes[1], b: nodes[0] }];
  seedLayout(nodes, links);
  const [anchor, neighbour] = nodes, initialX = neighbour.x;
  anchor.x = 500; anchor.pinned = true;
  for (let i = 0; i < 30; i++) stepLayout(nodes, links);
  assert.equal(anchor.x, 500);
  assert.ok(neighbour.x > initialX + 100);
  anchor.pinned = false; stepLayout(nodes, links);
  assert.ok(anchor.x < 500);
});

test("signals follow visible evidence to its own alert and incident", () => {
  const host = { type: "host" }, ip = { type: "src_ip" };
  const alert = { type: "alert" }, other = { type: "alert", id: 2 };
  const incident = { type: "incident" }, unrelated = { type: "incident", id: 7 };
  const links = [
    { type: "membership", a: alert, b: incident }, { type: "membership", a: other, b: unrelated },
    { type: "evidence", a: alert, b: host }, { type: "evidence", a: other, b: ip },
    { type: "correlation", a: alert, b: other },
  ];
  for (const focus of [null, host, alert, incident]) assert.deepEqual(signalChains(links, focus), [[host, alert, incident]]);
  assert.deepEqual(signalChains(links, ip), [[ip, other, unrelated]]);
  assert.deepEqual(signalChains(links.slice(2), host), [[host, alert]]);
  assert.deepEqual(signalChains(links.slice(0, 2), incident), [[alert, incident]]);
  assert.deepEqual(signalChains([], null), []);
});

test("a dense incident and shared entity settle within the first paint budget", () => {
  const hub = { type: "incident", id: 0 }, host = { type: "host", id: 1 };
  const alerts = Array.from({ length: 180 }, (_, i) => ({ type: "alert", id: i + 2 }));
  const nodes = [hub, host, ...alerts];
  const edges = alerts.flatMap(a => [
    { a, b: hub, type: "membership" }, { a, b: host, type: "evidence" },
  ]);
  seedLayout(nodes, edges);
  const start = performance.now();
  for (let step = 0; step < 140; step++) {
    stepLayout(nodes, edges);
    // Check every step, before unsafe integer coordinates could hang an older solver.
    assert.ok(nodes.every(n => Math.abs(n.x) < 10000 && Math.abs(n.y) < 10000));
  }
  assert.ok(performance.now() - start < 1500);
});
