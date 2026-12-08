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

// Three incidents with two alerts each; incidents 0 and 2 share one host through their alerts.
function threeIncidents() {
  let id = 0;
  const node = type => ({ type, id: id++, ref: id });
  const incidents = [node("incident"), node("incident"), node("incident")];
  const nodes = [...incidents], edges = [];
  const link = (a, b, type) => edges.push({ a, b, type });
  const alerts = incidents.map(incident => [node("alert"), node("alert")].map(alert => {
    nodes.push(alert); link(alert, incident, "membership");
    const user = node("user"); nodes.push(user); link(alert, user, "evidence");
    return alert;
  }));
  const shared = node("host"); nodes.push(shared);
  link(alerts[0][0], shared, "evidence"); link(alerts[2][1], shared, "evidence");
  return { nodes, edges, incidents, alerts, shared };
}

test("each incident sits at the centre of its alerts, with its entities on an outer ring", () => {
  const { nodes, edges, incidents, alerts } = threeIncidents();
  const clusters = seedLayout(nodes, edges, 1.6);
  const dist = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
  for (const [i, incident] of incidents.entries()) {
    const own = clusters.find(c => c.hub === incident);
    for (const alert of alerts[i]) assert.ok(Math.abs(dist(alert, incident) - own.inner) < 1);
    for (const entity of own.entities) assert.ok(dist(entity, incident) >= own.outer - 1);
  }
  // Systems never overlap, and the two that share a host are packed side by side.
  for (const a of clusters) for (const b of clusters) {
    if (a !== b) assert.ok(Math.hypot(a.x - b.x, a.y - b.y) >= a.radius + b.radius);
  }
  const [x, , z] = incidents, [cx, cz] = [x, z].map(n => clusters.find(c => c.hub === n));
  assert.ok(dist(x, z) - cx.radius - cz.radius < 60);
});

test("a shared entity faces the other incident it links to", () => {
  const { nodes, edges, shared } = threeIncidents();
  seedLayout(nodes, edges, 1.6);
  const home = shared.group.root, other = nodes.find(n => n.type === "incident" && n !== home &&
    edges.some(e => e.b === shared && e.a.group.root === n));
  const toOther = Math.atan2(other.y - home.y, other.x - home.x);
  const toShared = Math.atan2(shared.y - home.y, shared.x - home.x);
  assert.ok(Math.abs(Math.atan2(Math.sin(toShared - toOther), Math.cos(toShared - toOther))) < Math.PI / 3);
});

test("settled marks keep clear of each other and stay near their places", () => {
  const hub = { type: "incident", id: 0, ref: 1 };
  const alerts = Array.from({ length: 40 }, (_, i) => ({ type: "alert", id: i + 1 }));
  const users = Array.from({ length: 11 }, (_, i) => ({ type: "user", id: i + 41 }));
  const nodes = [hub, ...alerts, ...users];
  const edges = alerts.flatMap((a, i) => [{ a, b: hub, type: "membership" },
    ...users.filter((_, j) => (i + j) % 3 === 0).map(b => ({ a, b, type: "evidence" }))]);
  seedLayout(nodes, edges);
  for (let step = 0; step < 180; step++) stepLayout(nodes, edges);
  for (const [i, a] of nodes.entries()) {
    assert.ok(Math.hypot(a.x - a.homeX, a.y - a.homeY) < 30);
    for (const b of nodes.slice(i + 1)) assert.ok(Math.hypot(a.x - b.x, a.y - b.y) > 20);
  }
});
