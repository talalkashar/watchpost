// The dashboard's investigation stage: the attack globe and its arcs. Until the globe is ready the stage
// shows only its dark background; the flat map is drawn only when WebGL is unavailable or the context is lost.
// It reads the investigation pulse: incidents, their alerts and the fictional source cities. Each arc
// takes its incident's hue from the Graph page's clusters, so a route and its cluster share a colour.
// The graph itself lives only on the Graph page; nothing is drawn over the globe.
import { galaxyGroups } from "./graph-galaxy.js";

const SEV = { critical: "#ff6b60", high: "#ffb55a", medium: "#e4d7ac", low: "#95abb9", info: "#95abb9" };
const GLOBE_ZOOM = { phone: .8, wide: .86 };
// A globe load that makes no progress (script or first earth images) for this long falls back to the flat
// map. The clock restarts at each finished step, so a slow load that keeps progressing still ends on the globe.
const STALL_MS = 10000;
const svgNs = "http://www.w3.org/2000/svg";

export function createStage(root, { onSelect = () => {}, stallMs = STALL_MS } = {}) {
  const reducedQuery = matchMedia("(prefers-reduced-motion: reduce)");
  const phoneQuery = matchMedia("(max-width: 760px)");
  const life = new AbortController();
  const on = (node, type, fn, opts) => node.addEventListener(type, fn, { signal: life.signal, ...opts });
  const globeBox = root.querySelector(".stage-globe");
  const flatBox = root.querySelector(".stage-flat");

  let pulse = null, graph = null, graphKey = "";
  let severity = null, incident = null, city = null;
  let orbit = null, loading = false, failed = false;
  let width = 0, height = 0, near = true, flatKey = "";

  root.dataset.render = "loading";

  // ---------- data ----------
  // Only the incident hues are kept: the clusters are drawn on the Graph page.
  function incidentHues(data) {
    const nodes = data.nodes.map((n, id) => ({ id, type: n.type, incident: n.incident ?? null,
      ref: n.type === "incident" ? n.incident : undefined }));
    const edges = data.edges.map(([s, t, type]) => ({ a: nodes[s], b: nodes[t], type })).filter(e => e.a && e.b);
    const hue = new Map();
    for (const g of galaxyGroups(nodes, edges)) if (g.root.type === "incident") hue.set(g.root.ref, g.hue);
    return { hue };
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
  // ---------- flat map (only without WebGL) ----------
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
    if (!failed || !window.WPMap || !pulse || !width || !height) return;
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
    if (life.signal.aborted || loading || orbit || failed) return;
    loading = true;
    const attempt = new AbortController(), signal = attempt.signal;
    const stop = () => attempt.abort();
    life.signal.addEventListener("abort", stop, { once: true });
    let gl, handed = false, settled = false, stall = 0;
    const progress = () => {
      if (settled) return;
      clearTimeout(stall);
      stall = setTimeout(() => {
        attempt.abort();
        if (!handed) gl?.getExtension("WEBGL_lose_context")?.loseContext();
        if (!life.signal.aborted) fallback();
      }, stallMs);
    };
    progress();
    try {
      const surface = document.createElement("canvas");
      gl = surface.getContext("webgl2", { alpha: true, antialias: true, powerPreference: "low-power" });
      if (!gl) throw Error("WebGL 2 unavailable");
      const { createOrbit } = await import("./orbit.js");
      if (signal.aborted) return;
      progress();
      handed = true;
      orbit = await createOrbit(globeBox, gl, {
        select: (c) => focus({ city: c }, true),
        drag: () => { city = null; incident = null; onSelect(selection()); sync(); },
        lost: () => fallback(),
        signal,
        progress,
      });
      if (signal.aborted) { orbit.dispose(); orbit = null; return; }
      orbit.data(rows(), hq());
      root.dataset.render = "globe";
      frameGlobe();
      if (city) { const a = pulse.arcs.find(r => r.city === city); if (a) orbit.fly(a); frameGlobe(); orbit.highlight(city); }
    } catch {
      if (!signal.aborted) fallback();
    } finally {
      settled = true;
      clearTimeout(stall);
      life.signal.removeEventListener("abort", stop);
      if (!handed) gl?.getExtension("WEBGL_lose_context")?.loseContext();
      loading = false;
      if (!signal.aborted) sync();
    }
  }
  function frameGlobe() {
    if (!orbit) return;
    orbit.fit();
    orbit.zoomBy(globeZoom());
  }
  function fallback() {
    failed = true;
    orbit?.dispose();
    orbit = null;
    root.dataset.render = "flat";
    root.dataset.failed = "true";
    sync();
  }

  function sync() {
    const rotate = !city && !severity;
    orbit?.state(near && !document.hidden, rotate, reducedQuery.matches);
    drawFlat();
  }

  function resize() {
    const r = root.getBoundingClientRect();
    width = Math.round(r.width); height = Math.round(r.height);
    flatKey = "";
    drawFlat();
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
    if (mark && root.dataset.render === "flat") focus({ city: mark.dataset.city });
  });
  on(reducedQuery, "change", sync);
  on(phoneQuery, "change", () => { frameGlobe(); sync(); });
  on(document, "visibilitychange", sync);
  const sizeObserver = new ResizeObserver(resize);
  sizeObserver.observe(root);
  const seen = new IntersectionObserver(([entry]) => { near = entry.isIntersecting; sync(); }, { rootMargin: "80px" });
  seen.observe(root);
  resize();

  const api = {
    data(next) {
      pulse = next;
      const key = JSON.stringify(next.graph);
      if (key !== graphKey) { graph = incidentHues(next.graph); graphKey = key; }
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
      if (!orbit && !failed) {
        const later = window.requestIdleCallback || ((fn) => setTimeout(fn, 300));
        later(() => loadGlobe(), { timeout: 1200 });
      }
    },
    focus,
    cycleIncident,
    selection,
    dispose() {
      life.abort();
      sizeObserver.disconnect();
      seen.disconnect();
      orbit?.dispose();
      orbit = null;
    },
  };
  return api;
}
