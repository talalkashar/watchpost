import { galaxyGroups } from "./graph-galaxy.js";

const tau = Math.PI * 2;
// Collision radius in layout units. Incidents are hubs, alerts are the smallest marks.
const room = n => n.type === "incident" ? 30 : n.type === "alert" ? 13 : 19;

// Spread angles around a circle so neighbours keep at least `gap` radians apart,
// moving each as little as possible from the side of the cluster it belongs to.
function spread(items, gap) {
  if (items.length < 2) return;
  gap = Math.min(gap, tau / items.length);
  for (let pass = 0; pass < 60; pass++) {
    items.sort((a, b) => a.angle - b.angle);
    let moved = false;
    for (let i = 0; i < items.length; i++) {
      const a = items[i], b = items[(i + 1) % items.length];
      const d = ((b.angle - a.angle) % tau + tau) % tau || (items.length === 1 ? tau : 0);
      if (d < gap - 1e-6) {
        const push = (gap - d) / 2;
        a.angle -= push; b.angle += push; moved = true;
      }
    }
    if (!moved) break;
  }
}

// Lay each incident out as its own small system: the incident at the centre, its alerts on an
// inner ring in time order and the hosts, users and addresses they share on an outer ring.
// Systems that share evidence are packed next to each other, and a shared entity sits on the
// side facing the other incident, so the lines between systems stay short.
export function seedLayout(nodes, edges, aspect = 1, groups = galaxyGroups(nodes, edges)) {
  const clusters = groups.map(group => {
    const hub = group.root;
    const alerts = group.members.filter(n => n !== hub && n.type === "alert").sort((a, b) => a.id - b.id);
    const entities = group.members.filter(n => n !== hub && n.type !== "alert");
    const inner = alerts.length ? Math.max(64, alerts.length * 30 / tau) : 0;
    const outer = Math.max(inner + 70, entities.length * 52 / tau, 64);
    const radius = (entities.length ? outer : inner) + 26;
    return Object.assign(group, { hub, alerts, entities, inner, outer, radius, x: 0, y: 0 });
  });
  const owner = new Map();
  for (const c of clusters) for (const n of c.members) owner.set(n, c);
  const weight = new Map(clusters.map(c => [c, new Map()]));
  for (const { type, a, b } of edges) {
    const ca = owner.get(a), cb = owner.get(b);
    if (type === "membership" || !ca || !cb || ca === cb) continue;
    weight.get(ca).set(cb, (weight.get(ca).get(cb) || 0) + 1);
    weight.get(cb).set(ca, (weight.get(cb).get(ca) || 0) + 1);
  }
  // Greedy packing: biggest system first, then whichever system shares the most with those placed.
  const placed = [], rest = [...clusters].sort((a, b) => b.members.length - a.members.length || a.hub.id - b.hub.id);
  const stretch = Math.sqrt(aspect);
  const norm = (x, y) => Math.hypot(x / stretch, y * stretch);
  while (rest.length) {
    let pick = 0, best = -1;
    for (const [i, c] of rest.entries()) {
      let w = 0;
      for (const p of placed) w += weight.get(c).get(p) || 0;
      if (w > best) { best = w; pick = i; }
    }
    const c = rest.splice(pick, 1)[0];
    if (placed.length) {
      let score = Infinity, x = 0, y = 0;
      for (const p of placed) {
        const shared = weight.get(c).get(p) ? 34 : 0;
        for (let k = 0; k < 36; k++) {
          const a = k * tau / 36, d = p.radius + c.radius + 18 + shared;
          const cx = p.x + d * Math.cos(a), cy = p.y + d * Math.sin(a);
          if (placed.some(q => Math.hypot(q.x - cx, q.y - cy) < q.radius + c.radius + 18 - 1e-6)) continue;
          let s = norm(cx, cy);
          for (const q of placed) s += (weight.get(c).get(q) || 0) * Math.hypot(q.x - cx, q.y - cy) * 0.35;
          if (s < score) { score = s; x = cx; y = cy; }
        }
      }
      c.x = x; c.y = y;
    }
    placed.push(c);
  }
  const put = (n, x, y, ox, oy) => Object.assign(n, { x, y, homeX: x, homeY: y, vx: 0, vy: 0, outX: ox, outY: oy });
  for (const c of clusters) {
    put(c.hub, c.x, c.y, 0, 1);
    c.alerts.forEach((n, i) => {
      // Leave the gap straight below the incident free for its label.
      const a = Math.PI / 2 + (i + 0.5) * tau / c.alerts.length;
      put(n, c.x + c.inner * Math.cos(a), c.y + c.inner * Math.sin(a), Math.cos(a), Math.sin(a));
    });
  }
  const linked = new Map();
  for (const { type, a, b } of edges) {
    if (type !== "evidence") continue;
    if (!linked.has(b)) linked.set(b, []);
    linked.get(b).push(a);
  }
  for (const c of clusters) {
    const ring = c.entities.map((n, i) => {
      let x = 0, y = 0, shared = false;
      for (const a of linked.get(n) || []) {
        const dx = a.x - c.x, dy = a.y - c.y, d = Math.hypot(dx, dy) || 1;
        const foreign = owner.get(a) !== c;
        shared ||= foreign;
        // Alerts of another system pull the entity toward that system.
        x += dx / d * (foreign ? 2 : 1); y += dy / d * (foreign ? 2 : 1);
      }
      const fallback = (i + 0.5) * tau / c.entities.length - Math.PI / 2;
      const angle = Math.hypot(x, y) > 0.35 ? Math.atan2(y, x) : fallback;
      return { n, angle, shared };
    });
    spread(ring, 52 / c.outer);
    // Each entity gets its own lane between the two rings for the lines to its alerts.
    ring.sort((p, q) => p.angle - q.angle).forEach(({ n }, k) => {
      n.lane = c.inner ? c.inner + 14 + (c.outer - c.inner - 28) * (k + .5) / ring.length : 0;
    });
    for (const { n, angle, shared } of ring) {
      const r = c.outer + (shared ? 22 : 0);
      put(n, c.x + r * Math.cos(angle), c.y + r * Math.sin(angle), Math.cos(angle), Math.sin(angle));
    }
  }
  for (const n of nodes) if (n.homeX === undefined) put(n, 0, 0, 0, 1);
  return clusters;
}

// The structure is fixed by seedLayout. Each step only keeps marks from overlapping, eases
// every node back to its place, and lets a pinned (dragged) node pull its direct neighbours.
export function stepLayout(nodes, edges) {
  const spacing = 64, cols = 65536;
  const grid = new Map();
  for (const n of nodes) {
    const gx = Math.floor(n.x / spacing), gy = Math.floor(n.y / spacing);
    for (let i = -1; i <= 1; i++) {
      for (let j = -1; j <= 1; j++) {
        const near = grid.get((gx + i) + (gy + j) * cols);
        if (!near) continue;
        for (const m of near) {
          const dx = m.x - n.x, dy = m.y - n.y, d = Math.max(0.5, Math.hypot(dx, dy));
          const min = room(n) + room(m);
          if (d >= min) continue;
          const f = (min - d) / d * 0.22;
          n.vx -= dx * f; n.vy -= dy * f;
          m.vx += dx * f; m.vy += dy * f;
        }
      }
    }
    const key = gx + gy * cols;
    if (!grid.has(key)) grid.set(key, []);
    grid.get(key).push(n);
  }
  for (const { a, b } of edges) {
    if (a.pinned === b.pinned) continue;
    const [anchor, n] = a.pinned ? [a, b] : [b, a];
    const dx = anchor.x - n.x, dy = anchor.y - n.y;
    const f = (1 - 70 / Math.max(1, Math.hypot(dx, dy))) * 0.03;
    n.vx += dx * f; n.vy += dy * f;
  }
  for (const n of nodes) {
    if (n.pinned) { n.vx = n.vy = 0; continue; }
    if (n.homeX !== undefined) { n.vx += (n.homeX - n.x) * 0.045; n.vy += (n.homeY - n.y) * 0.045; }
    n.vx *= 0.62; n.vy *= 0.62;
    n.x += n.vx; n.y += n.vy;
  }
}

// API evidence links point from alert to entity. Play them back toward the alert,
// then follow its actual membership link to the incident. Never join unrelated alerts.
export function signalChains(links, focus) {
  const members = links.filter(e => e.type === "membership");
  const evidence = links.filter(e => e.type === "evidence");
  const active = focus || members[0]?.b || evidence[0]?.a;
  if (!active) return [];
  const cases = new Map();
  for (const e of members) {
    if (active.type !== "incident" || active === e.b) cases.set(e.a, e.b);
  }
  const chains = [];
  for (const link of evidence) {
    const incident = cases.get(link.a);
    if (active !== link.a && active !== link.b && active !== incident) continue;
    chains.push([link.b, link.a, incident].filter(Boolean));
    if (chains.length === 3) break;
  }
  if (!chains.length) {
    for (const e of members) {
      if (e.a === active || e.b === active) chains.push([e.a, e.b]);
      if (chains.length === 3) break;
    }
  }
  return chains;
}
