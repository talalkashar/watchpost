// The landing "stage": the attack globe and the investigation graph drawn as one surface.
// Both read the same pulse: incidents (each with the Graph page's hue), their alerts, and the
// fictional source cities. The globe comes from orbit.js, the clusters from the Graph page's own
// layout and nebula code; graph.js itself is not involved. On a phone only one layer animates.
import { seedLayout, stepLayout } from "./graph-layout.js";
import { galaxyGroups, nebulaTile } from "./graph-galaxy.js";
import { fitFrame } from "./graph-camera.js";

const SEV = { critical: "#ff6b60", high: "#ffb55a", medium: "#e4d7ac", low: "#95abb9", info: "#95abb9" };
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const GLOBE_ZOOM = { phone: .62, wide: .7 };
const svgNs = "http://www.w3.org/2000/svg";

export function lowPowerDevice() {
  const c = navigator.connection;
  return Boolean(c?.saveData) || (navigator.deviceMemory > 0 && navigator.deviceMemory <= 2) ||
    (navigator.hardwareConcurrency > 0 && navigator.hardwareConcurrency <= 2);
}

export function createStage(root, { lowPower = lowPowerDevice(), onSelect = () => {} } = {}) {
  const reducedQuery = matchMedia("(prefers-reduced-motion: reduce)");
  const phoneQuery = matchMedia("(max-width: 760px)");
  const life = new AbortController();
  const on = (node, type, fn, opts) => node.addEventListener(type, fn, { signal: life.signal, ...opts });
  const halo = root.querySelector(".stage-halo");
  const globeBox = root.querySelector(".stage-globe");
  const flatBox = root.querySelector(".stage-flat");
  const ctx = halo.getContext("2d");
  const tiles = new Map();

  let pulse = null, graph = null, graphKey = "";
  let mode = "composite", severity = null, incident = null, city = null;
  let orbit = null, loading = false, failed = false, wantGlobe = !lowPower;
  let width = 0, height = 0, raf = 0, last = 0, spin = 0, near = true, zoom = 1, flatKey = "";

  root.dataset.mode = mode;
  root.dataset.render = "flat";

  // ---------- data ----------
  function buildGraph(data) {
    const nodes = data.nodes.map((n, id) => ({ id, type: n.type, severity: n.severity, incident: n.incident ?? null,
      city: n.city || null, ref: n.type === "incident" ? n.incident : undefined }));
    const edges = data.edges.map(([s, t, type]) => ({ a: nodes[s], b: nodes[t], type })).filter(e => e.a && e.b);
    seedLayout(nodes, edges, 1);
    for (let i = 0; i < 140; i++) stepLayout(nodes, edges);
    const groups = galaxyGroups(nodes, edges);
    const hue = new Map();
    for (const g of groups) {
      if (g.root.type === "incident") hue.set(g.root.ref, g.hue);
      g.incident = g.root.type === "incident" ? g.root.ref : g.root.incident;
      g.sev = g.members.reduce((s, n) => (RANK[n.severity] > RANK[s] ? n.severity : s), "info");
    }
    return { nodes, edges, groups, hue };
  }

  const arcColor = (arc) => {
    const h = graph?.hue.get(arc.incident);
    return h === undefined ? SEV[arc.severity] || SEV.info : `hsl(${h} 92% 66%)`;
  };
  const visibleArcs = () => (pulse?.arcs || []).filter(a => !severity || a.severity === severity);
  const rows = () => visibleArcs().map(a => ({ city: a.city, lat: a.lat, lon: a.lon, events: a.count, ips: 1,
    sev: a.severity in SEV ? a.severity : "info", color: arcColor(a) }));
  const hq = () => (pulse?.hq ? { city: pulse.hq.name, lat: pulse.hq.lat, lon: pulse.hq.lon } : null);

  // ---------- geometry ----------
  const globeZoom = () => (phoneQuery.matches ? GLOBE_ZOOM.phone : GLOBE_ZOOM.wide);
  const globeOn = () => Boolean(orbit) && root.dataset.render === "globe";
  function disc() {
    if (globeOn() && mode === "composite") return orbit.disc();
    return { cx: width / 2, cy: height / 2, radius: 0 };
  }
  function projector() {
    const nodes = graph.nodes;
    if (mode === "composite" && globeOn()) {
      const { cx, cy, radius } = disc();
      let mx = 0, my = 0;
      for (const n of nodes) { mx += n.x; my += n.y; }
      mx /= nodes.length || 1; my /= nodes.length || 1;
      const far = Math.max(1, ...nodes.map(n => Math.hypot(n.x - mx, n.y - my)));
      const inner = radius * 1.1, outerX = width / 2 - 10, outerY = height / 2 - 10;
      return (n) => {
        const dx = n.x - mx, dy = n.y - my, r = Math.hypot(dx, dy) / far, a = Math.atan2(dy, dx) + spin;
        const k = Math.sqrt(r);
        return { x: cx + Math.cos(a) * (inner + k * Math.max(8, outerX - inner)),
          y: cy + Math.sin(a) * (inner + k * Math.max(8, outerY - inner)) };
      };
    }
    const f = fitFrame(nodes, width, height);
    const s = f.scale * zoom, ox = (f.left + f.right) / 2, oy = (f.top + f.bottom) / 2;
    return (n) => ({ x: width / 2 + (n.x - ox) * s, y: height / 2 + (n.y - oy) * s });
  }

  // ---------- halo / galaxy drawing ----------
  function tile(group) {
    if (!tiles.has(group.seed)) tiles.set(group.seed, nebulaTile(group, Math.min(900, 160 + group.members.length * 40)));
    return tiles.get(group.seed);
  }
  function dimmed(group) {
    if (severity && RANK[group.sev] < RANK[severity]) return true;
    return incident !== null && group.incident !== incident;
  }
  function drawHalo(now = performance.now()) {
    if (!width || !height) return;
    ctx.clearRect(0, 0, width, height);
    if (!graph || !graph.nodes.length) return;
    const project = projector();
    const pos = new Map(graph.nodes.map(n => [n, project(n)]));
    const full = mode === "graph";
    // A phone's composite is small: the network around the globe gets brighter clouds and bigger nodes so it reads
    // as part of the picture rather than a faint smudge behind the globe.
    const boost = !full && phoneQuery.matches;
    const breathe = animating() ? now * .001 : 0;
    const unit = Math.min(width, height);
    ctx.globalCompositeOperation = "lighter";
    for (const g of graph.groups) {
      let x = 0, y = 0;
      for (const n of g.members) { const p = pos.get(n); x += p.x; y += p.y; }
      g.cx = x / g.members.length; g.cy = y / g.members.length;
      const size = Math.min(unit * (full ? .5 : boost ? .44 : .32), (full ? 34 : boost ? 30 : 22) * Math.sqrt(g.members.length) + 30);
      ctx.globalAlpha = (dimmed(g) ? .12 : full || boost ? .9 : .7) * (1 + .08 * Math.sin(breathe + g.seed));
      ctx.drawImage(tile(g), g.cx - size / 2, g.cy - size / 2, size, size);
    }
    ctx.globalCompositeOperation = "source-over";
    ctx.lineWidth = 1;
    for (const e of graph.edges) {
      // Around the globe only a cluster's own links are drawn; links between clusters would cross the globe.
      if (!full && e.a.group !== e.b.group) continue;
      const a = pos.get(e.a), b = pos.get(e.b), g = e.a.group;
      ctx.globalAlpha = dimmed(g) ? .04 : e.type === "membership" ? (boost ? .6 : .32) : boost ? .3 : .14;
      ctx.strokeStyle = e.type === "membership" ? `hsl(${g.hue} 80% 80%)` : "#dfe7ff";
      ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
    }
    for (const n of graph.nodes) {
      const p = pos.get(n), g = n.group, dim = dimmed(g);
      const r = (n.type === "incident" ? 3.4 : n.type === "alert" ? 2.3 : 1.6) * (boost ? 1.5 : 1);
      const glow = .5 + .5 * Math.sin(breathe * 1.6 + n.id);
      ctx.globalAlpha = (dim ? .05 : boost ? .4 : .22) * (animating() ? .7 + .3 * glow : 1);
      ctx.fillStyle = `hsl(${g.hue} 95% 70%)`;
      ctx.beginPath(); ctx.arc(p.x, p.y, r * 3.2, 0, 2 * Math.PI); ctx.fill();
      ctx.globalAlpha = dim ? .25 : 1;
      ctx.fillStyle = n.type === "incident" ? "#fff" : `hsl(${g.hue} 96% 78%)`;
      ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, 2 * Math.PI); ctx.fill();
    }
    ctx.globalAlpha = 1;
    // Incident names, as on the Graph page: all in graph mode, only the focused one around the globe.
    ctx.font = "500 11px ui-monospace, Menlo, monospace";
    for (const g of graph.groups) {
      if (g.root.type !== "incident" || dimmed(g)) continue;
      if (!full && g.incident !== incident) continue;
      const p = pos.get(g.root), text = `Incident ${g.incident}`;
      const w = ctx.measureText(text).width + 10, x = Math.min(width - w - 4, Math.max(4, p.x + 8)), y = Math.max(4, p.y - 22);
      ctx.fillStyle = "rgba(5,8,12,.78)"; ctx.beginPath(); ctx.roundRect(x, y, w, 17, 4); ctx.fill();
      ctx.fillStyle = "#f2f4f8"; ctx.fillText(text, x + 5, y + 12.5);
    }
    // The claim of the stage: this city on the globe is that cluster in the graph.
    const focus = incident !== null && graph.groups.find(g => g.incident === incident && g.root.type === "incident");
    const place = city && pulse?.arcs.find(a => a.city === city);
    if (focus && place && mode === "composite" && globeOn()) {
      const s = orbit.screen(place), d = disc();
      const angle = Math.atan2(s.y - d.cy, s.x - d.cx);
      const from = s.visible ? { x: d.cx + Math.cos(angle) * d.radius, y: d.cy + Math.sin(angle) * d.radius } : null;
      if (from) {
        ctx.strokeStyle = `hsl(${focus.hue} 92% 72%)`; ctx.lineWidth = 1.2; ctx.setLineDash([4, 4]);
        ctx.beginPath(); ctx.moveTo(from.x, from.y); ctx.lineTo(focus.cx, focus.cy); ctx.stroke(); ctx.setLineDash([]);
      }
    }
    if (focus) {
      ctx.strokeStyle = "#fff"; ctx.globalAlpha = .8; ctx.lineWidth = 1.2;
      ctx.beginPath(); ctx.arc(focus.cx, focus.cy, full ? 30 : 20, 0, 2 * Math.PI); ctx.stroke(); ctx.globalAlpha = 1;
    }
  }

  // ---------- flat map (first paint, low power, no WebGL) ----------
  function placeFlatLabels(labels, occupied, mw, mh) {
    // Measure in SVG coordinates after mounting the text, so each name uses its actual font.
    const sizes = labels.map(({ label }) => label.getBBox());
    labels.forEach(({ label, x, y }, i) => {
      const box = sizes[i], gap = 4;
      const clamp = (value, max) => Math.max(gap, Math.min(value, max - gap));
      const sides = [x + 11, x - 11 - box.width].map(left => clamp(left, mw - box.width));
      let best, leastOverlap = Infinity;
      // Try both sides of the marker before looking one text row farther away.
      for (let offset = 0; offset < mh && leastOverlap > 0; offset += box.height + gap) {
        for (const top of [y - 5 - box.height - offset, y + 5 + offset]) {
          for (const left of sides) {
            const t = clamp(top, mh - box.height), right = left + box.width, bottom = t + box.height;
            const overlap = occupied.reduce((sum, b) => sum +
              Math.max(0, Math.min(right, b.right + gap) - Math.max(left, b.left - gap)) *
              Math.max(0, Math.min(bottom, b.bottom + gap) - Math.max(t, b.top - gap)), 0);
            if (overlap < leastOverlap) {
              best = { left, right, top: t, bottom };
              leastOverlap = overlap;
            }
          }
        }
      }
      label.setAttribute("x", best.left - box.x);
      label.setAttribute("y", best.top - box.y);
      occupied.push(best);
    });
  }

  function drawFlat() {
    if (!window.WPMap || !pulse || !width || !height) return;
    const mw = Math.min(width, height * (360 / 140)), mh = mw * (140 / 360);
    const key = `${mw}x${mh}`;
    if (flatKey !== key) {
      flatBox.replaceChildren(new DOMParser().parseFromString(WPMap.baseMap(mw, mh, { step: 2.2 }), "image/svg+xml").documentElement);
      flatKey = key;
    }
    const svg = flatBox.querySelector("svg"), site = hq();
    if (!svg || !site) return;
    const [hx, hy] = WPMap.project(site.lon, site.lat, mw, mh);
    const arcs = svg.querySelector("g.arcs"), marks = svg.querySelector("g.marks");
    arcs.replaceChildren(); marks.replaceChildren();
    const make = (tag, attrs) => {
      const n = document.createElementNS(svgNs, tag);
      for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
      return n;
    };
    const labels = [], occupied = [];
    const reserveMarker = (x, y) => occupied.push({ left: x - 7, right: x + 7, top: y - 7, bottom: y + 7 });
    reserveMarker(hx, hy);
    for (const a of visibleArcs()) {
      const [x, y] = WPMap.project(a.lon, a.lat, mw, mh), color = arcColor(a), dim = city && a.city !== city;
      arcs.append(make("path", { d: WPMap.arcPath([a.lon, a.lat], [site.lon, site.lat], mw, mh), fill: "none",
        stroke: color, "stroke-width": 1 + Math.log2(1 + a.count) / 4, opacity: dim ? .25 : .9 }));
      const g = make("g", { class: `mk${a.city === city ? " is-selected" : ""}`, "data-city": a.city });
      g.style.color = color;  // CSSOM, not a style attribute: the CSP has no 'unsafe-inline'
      g.append(make("circle", { class: "halo", cx: x, cy: y, r: 7 }), make("circle", { class: "core", cx: x, cy: y, r: 3 }));
      const label = make("text", { class: "ml" });
      label.textContent = a.city;
      g.append(label);
      marks.append(g);
      labels.push({ label, x, y });
      reserveMarker(x, y);
    }
    placeFlatLabels(labels, occupied, mw, mh);
    const ring = make("g", { class: "hq" });
    ring.append(make("circle", { class: "ring", cx: hx, cy: hy, r: 8 }), make("circle", { class: "core", cx: hx, cy: hy, r: 2.5 }));
    marks.append(ring);
  }

  // ---------- globe ----------
  async function loadGlobe() {
    if (life.signal.aborted || loading || orbit || failed || !wantGlobe) return;
    loading = true;
    const signal = life.signal;
    let gl, handed = false;
    try {
      const surface = document.createElement("canvas");
      gl = surface.getContext("webgl2", { alpha: true, antialias: true, powerPreference: "low-power" });
      if (!gl) throw Error("WebGL 2 unavailable");
      const { createOrbit } = await import("./orbit.js");
      if (signal.aborted) return;
      handed = true;
      orbit = await createOrbit(globeBox, gl, {
        select: (c) => focus({ city: c }, true),
        drag: () => { city = null; incident = null; onSelect(selection()); sync(); },
        lost: () => fallback(),
        signal,
      });
      if (signal.aborted) { orbit.dispose(); orbit = null; return; }
      orbit.data(rows(), hq());
      root.dataset.render = "globe";
      frameGlobe();
      if (city) { const a = pulse.arcs.find(r => r.city === city); if (a) orbit.fly(a); frameGlobe(); orbit.highlight(city); }
    } catch {
      if (!signal.aborted) fallback();
    } finally {
      if (!handed) gl?.getExtension("WEBGL_lose_context")?.loseContext();
      loading = false;
      if (!signal.aborted) sync();
    }
  }
  function frameGlobe() {
    if (!orbit) return;
    orbit.fit();
    if (mode === "composite") orbit.zoomBy(globeZoom());
  }
  function fallback() {
    failed = true;
    orbit?.dispose();
    orbit = null;
    root.dataset.render = "flat";
    root.dataset.failed = "true";
    sync();
  }

  // ---------- motion ----------
  function animating() {
    if (reducedQuery.matches || !near || document.hidden) return false;
    if (mode === "graph") return true;
    return !phoneQuery.matches && globeOn();  // a phone animates the globe only
  }
  function loop(now) {
    raf = 0;
    if (!animating()) { drawHalo(); return; }
    const dt = last ? Math.min(.08, (now - last) / 1000) : 0;
    last = now;
    if (mode === "composite" && !city) spin += dt * .03;
    drawHalo(now);
    raf = requestAnimationFrame(loop);
  }
  function sync() {
    root.dataset.mode = mode;
    const rotate = mode === "composite" && !city && !severity;
    orbit?.state(near && !document.hidden, rotate, reducedQuery.matches);
    if (mode === "graph") root.dataset.render = orbit ? "globe" : root.dataset.render;
    drawFlat();
    if (animating()) { if (!raf) { last = 0; raf = requestAnimationFrame(loop); } }
    else { cancelAnimationFrame(raf); raf = 0; drawHalo(); }
    for (const b of root.querySelectorAll("[data-stage-mode]")) b.setAttribute("aria-pressed", String(b.dataset.stageMode === mode));
    const opt = root.querySelector(".stage-3d");
    if (opt) opt.hidden = !(lowPower && !wantGlobe && !failed);
  }

  function resize() {
    const r = halo.getBoundingClientRect();
    width = Math.round(r.width); height = Math.round(r.height);
    const dpr = Math.min(devicePixelRatio || 1, 2);
    halo.width = Math.round(width * dpr); halo.height = Math.round(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    flatKey = "";
    drawFlat();
    drawHalo();
  }

  // ---------- selection ----------
  function selection() {
    const arc = city ? pulse?.arcs.find(a => a.city === city) : null;
    return { incident, city, severity, arc, latest: pulse?.latest || null };
  }
  function focus(next = {}, fromGlobe = false) {
    if ("severity" in next) severity = next.severity || null;
    if ("incident" in next) {
      incident = next.incident ?? null;
      city = incident === null ? null : (pulse?.arcs.find(a => a.incident === incident)?.city || null);
    }
    if ("city" in next) {
      city = next.city || null;
      const arc = city && pulse?.arcs.find(a => a.city === city);
      incident = arc ? arc.incident ?? null : null;
    }
    if (orbit) {
      orbit.data(rows(), hq());
      orbit.highlight(city);
      const arc = city && pulse?.arcs.find(a => a.city === city);
      if (arc && !fromGlobe) { orbit.fly(arc); frameGlobe(); }
      else if (arc) frameGlobe();
      // The link line reads the camera once the flight settles.
      setTimeout(() => { if (!raf) drawHalo(); }, reducedQuery.matches ? 0 : 1200);
    }
    onSelect(selection());
    sync();
  }
  function cycleIncident() {
    const list = (pulse?.graph.nodes || []).filter(n => n.type === "incident").map(n => n.incident);
    if (!list.length) return focus({ incident: null });
    const at = list.indexOf(incident);
    focus({ incident: list[(at + 1) % list.length] });
  }

  // ---------- input ----------
  on(root, "click", (e) => {
    const mark = e.target.closest?.(".mk");
    if (mark && root.dataset.render === "flat") return focus({ city: mark.dataset.city });
    if (e.target.closest("button, a")) return;
    if (!graph) return;
    const box = halo.getBoundingClientRect(), x = e.clientX - box.left, y = e.clientY - box.top;
    if (mode === "composite" && globeOn()) {
      const d = disc();
      if (Math.hypot(x - d.cx, y - d.cy) <= d.radius) return;  // the globe's own taps pick cities
    }
    let best = null, dist = 44;
    for (const g of graph.groups) {
      if (g.cx === undefined) continue;
      const dd = Math.hypot(g.cx - x, g.cy - y);
      if (dd < dist) { best = g; dist = dd; }
    }
    if (best) focus({ incident: best.incident ?? null });
  });
  for (const b of root.querySelectorAll("[data-stage-mode]")) on(b, "click", () => api.mode(b.dataset.stageMode));
  for (const b of root.querySelectorAll("[data-stage-zoom]")) {
    on(b, "click", () => {
      const step = b.dataset.stageZoom;
      if (mode === "composite" && globeOn()) {
        if (step === "fit") frameGlobe(); else orbit.zoomBy(step === "in" ? 1.25 : 1 / 1.25);
        return;
      }
      zoom = step === "fit" ? 1 : Math.max(.5, Math.min(4, zoom * (step === "in" ? 1.25 : 1 / 1.25)));
      drawHalo();
    });
  }
  const opt = root.querySelector(".stage-3d");
  if (opt) on(opt, "click", () => { wantGlobe = true; loadGlobe(); sync(); });
  on(reducedQuery, "change", sync);
  on(phoneQuery, "change", () => { frameGlobe(); sync(); });
  on(document, "visibilitychange", sync);
  const sizeObserver = new ResizeObserver(resize);
  sizeObserver.observe(halo);
  const seen = new IntersectionObserver(([entry]) => { near = entry.isIntersecting; sync(); }, { rootMargin: "80px" });
  seen.observe(root);
  resize();

  const api = {
    data(next) {
      pulse = next;
      const key = JSON.stringify(next.graph);
      if (key !== graphKey) { graph = buildGraph(next.graph); graphKey = key; tiles.clear(); }
      if (city) {
        const arc = next.arcs.find(a => a.city === city);
        city = arc?.city ?? null;
        incident = arc?.incident ?? null;
      } else if (!next.graph.nodes.some(n => n.type === "incident" && n.incident === incident)) {
        incident = null;
      }
      orbit?.data(rows(), hq());
      orbit?.highlight(city);
      sync();
      if (!orbit && wantGlobe && !failed) {
        const later = window.requestIdleCallback || ((fn) => setTimeout(fn, 300));
        later(() => loadGlobe(), { timeout: 1200 });
      }
    },
    mode(next) {
      if (next !== "composite" && next !== "graph") return;
      mode = next;
      zoom = 1;
      frameGlobe();
      sync();
    },
    focus,
    cycleIncident,
    selection,
    get modeName() { return mode; },
    dispose() {
      cancelAnimationFrame(raf);
      life.abort();
      sizeObserver.disconnect();
      seen.disconnect();
      orbit?.dispose();
      orbit = null;
    },
  };
  return api;
}
