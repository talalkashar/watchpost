"use strict";

// The Globe/Graph choice outlives a rebuilt map panel (Map details, leaving the dashboard) for this page load.
let investigationViewMode = "composite";

// Graph edges index into the node array. Keep each visible route’s incident and
// its evidence together, then reindex the surviving edges for the renderer.
function investigationForView(pulse, severities) {
  if (DASH_FILTERS.all.every(s => severities.includes(s))) return pulse;
  const arcs = pulse.arcs.filter(a => mapSeverityVisible(a.severity, severities));
  const cities = new Set(arcs.map(a => a.city));
  const incidents = new Set(arcs.map(a => a.incident).filter(id => id != null));
  const { nodes, edges } = pulse.graph;
  const keep = new Set();
  nodes.forEach((node, i) => { if (incidents.has(node.incident)) keep.add(i); });
  for (const [source, target, type] of edges) {
    if (type === "evidence" && keep.has(source) && (!nodes[target].city || cities.has(nodes[target].city))) keep.add(target);
  }
  const indices = new Map();
  const visibleNodes = nodes.filter((_, i) => {
    if (!keep.has(i)) return false;
    indices.set(i, indices.size);
    return true;
  });
  const visibleEdges = edges.filter(([s, t]) => keep.has(s) && keep.has(t))
    .map(([s, t, type]) => [indices.get(s), indices.get(t), type]);
  return { ...pulse, arcs, graph: { nodes: visibleNodes, edges: visibleEdges } };
}

// Each dashboard mount owns one controller. Only an intersecting card in globe
// mode imports the renderer and imagery.
class AttackMapView {
  constructor() {
    this.motion = matchMedia("(prefers-reduced-motion: reduce)");
    this.combined = true;
    this.wantGlobe = true;
    this.active = false;
    this.rows = [];
    this.severities = DASH_FILTERS.all;
    this.selected = null;
    this.running = !this.motion.matches;
    this.life = new AbortController();
    const on = (node, type, fn) => node.addEventListener(type, fn, { signal: this.life.signal });
    const modeButton = (id, text) => el("button", { id, type: "button", "aria-pressed": "false" }, text);
    this.flatButton = modeButton("map-flat", "2D");
    this.globeButton = modeButton("map-globe", "3D");
    this.motionButton = el("button", { class: "orbit-motion", type: "button", hidden: true });
    const cameraButton = (label, text, action) => {
      const button = el("button", { type: "button", title: label, "aria-label": label }, text);
      on(button, "click", action);
      return button;
    };
    // Overhead is the tactical "god's-eye" camera: straight down on HQ with range rings.
    this.overheadButton = cameraButton("Overhead view of HQ with range rings", "Overhead", () => this.overhead());
    this.overheadButton.classList.add("orbit-overhead");
    this.overheadButton.setAttribute("aria-pressed", "false");
    this.zoomControls = el("div", { class: "orbit-zoom", role: "group", "aria-label": "Globe camera", hidden: true },
      cameraButton("Zoom out", "−", () => this.orbit?.zoomBy(1 / 1.3)),
      cameraButton("Zoom in", "+", () => this.orbit?.zoomBy(1.3)),
      cameraButton("Fit globe", "Fit", () => this.orbit?.fit()),
      this.overheadButton);
    this.stage = el("div", { class: "orbit-stage" },
      el("div", { class: "mapwrap", id: "map" }),
      el("span", { class: "orbit-bearing", "aria-hidden": "true" }));
    const cameraTools = el("div", { class: "orbit-tools" }, this.zoomControls,
      el("span", { class: "orbit-hint" }, "Tap to steer", el("br"), " Pinch to zoom"), this.motionButton);
    this.list = el("div", { class: "orbit-list" });
    this.detail = el("div", { class: "orbit-detail", "aria-live": "polite" });
    this.side = el("aside", { id: "map-side", "aria-label": "Attack routes" },
      el("div", { class: "orbit-list-head" }, el("h3", {}, "Busiest arcs"), el("span", {}, "Events")), this.list, this.detail);
    this.legend = el("details", { class: "orbit-key" },
      el("summary", {}, "Map key"), el("div", { class: "orbit-swatches" },
        ...["critical", "high", "medium", "low", "HQ target"].map(s =>
          el("span", {}, el("i", { class: s === "HQ target" ? "orbit-hq" : `dot sev-${s}` }), s))));
    const narrow = matchMedia("(max-width: 760px)");
    this.legend.open = !narrow.matches;
    on(narrow, "change", () => { this.legend.open = !narrow.matches; });
    const metric = (label, id) => el("div", {}, el("dt", {}, label), el("dd", { id }, "—"));
    this.combinedStage = el("div", { class: "investigation-stage" },
      el("canvas", { class: "stage-halo", "aria-hidden": "true" }),
      el("div", { class: "stage-flat" }),
      el("div", { class: "stage-globe" }, el("span", { class: "orbit-bearing", "aria-hidden": "true" })),
      el("button", { type: "button", class: "stage-3d", hidden: true }, "Enable 3D"),
      // The stage wires these: the globe and the graph each get the whole surface, never both at once.
      el("div", { class: "stage-switch", role: "group", "aria-label": "Investigation view" },
        el("button", { type: "button", "data-stage-mode": "composite", "aria-pressed": String(investigationViewMode === "composite") }, "Globe"),
        el("button", { type: "button", "data-stage-mode": "graph", "aria-pressed": String(investigationViewMode === "graph") }, "Graph")));
    on(this.combinedStage, "click", e => {
      const chosen = e.target.closest("[data-stage-mode]")?.dataset.stageMode;
      if (chosen) investigationViewMode = chosen;
    });
    this.caseLink = el("a", { hidden: true });
    this.stageStatus = el("span", { role: "status" }, "Loading investigation…");
    this.retry = el("button", { type: "button", class: "ghost", hidden: true }, "Retry investigation");
    on(this.retry, "click", () => this.loadInvestigation(true));
    this.nextCase = el("button", { type: "button", class: "ghost", disabled: true }, "Next incident");
    on(this.nextCase, "click", () => this.composite?.cycleIncident());
    this.detailToggle = el("button", { type: "button", class: "ghost" }, "Map details");
    on(this.detailToggle, "click", () => this.setCombined(!this.combined));
    this.card = panel("p-map", "Investigation map", [this.detailToggle,
      el("div", { class: "orbit-modes", role: "group", "aria-label": "Map projection" }, this.globeButton, this.flatButton)],
      el("div", { class: "combined-view" }, this.combinedStage,
        el("div", { class: "combined-tools" }, this.stageStatus, this.retry, this.caseLink, this.nextCase,
          el("a", { href: "#graph" }, "Open full graph"))),
      el("div", { class: "orbit-main" }, el("div", { class: "orbit-view" }, this.stage, cameraTools), this.side),
      el("dl", { class: "orbit-metrics" }, metric("Mapped arcs", "map-count"), metric("Events/min", "map-rate"),
        metric("Last event", "map-last"), metric("UTC clock", "map-clock")),
      el("div", { class: "orbit-foot" }, this.legend, el("span", { id: "map-unknown" })));
    this.card.dataset.combined = "true";
    on(this.flatButton, "click", () => this.mode(false));
    on(this.globeButton, "click", () => this.mode(true));
    on(this.motionButton, "click", () => {
      this.running = !this.running;
      if (this.running) this.select(null);
      this.refreshMode();
    });
    on(this.motion, "change", () => {
      this.running = !this.motion.matches;
      this.mode(!this.motion.matches);
    });
    on(this.stage, "click", e => {
      const city = e.target.closest(".mk")?.dataset.city;
      if (city) this.select(city);
    });
    on(this.list, "click", e => this.select(e.target.closest("button")?.dataset.city));
    on(this.list, "pointerover", e => {
      if (e.pointerType !== "mouse") return;
      const city = e.target.closest("button")?.dataset.city;
      clearTimeout(this.hover);
      if (city) this.hover = setTimeout(() => this.select(city), 350);
    });
    on(this.list, "pointerleave", () => clearTimeout(this.hover));
    on(document, "visibilitychange", () => this.refreshMode());
    this.observer = new IntersectionObserver(([entry]) => {
      this.near = entry.isIntersecting;
      this.refreshMode();
    }, { rootMargin: "120px" });
    this.observer.observe(this.card);
    this.refreshMode();
  }

  setCombined(on) {
    this.combined = on;
    this.card.dataset.combined = String(on);
    this.detailToggle.textContent = on ? "Map details" : "Combined view";
    if (on) this.loadInvestigation(true);
    else {
      this.composite?.dispose();
      this.composite = null;
      Dash.redraw();
    }
    this.refreshMode();
  }

  async loadInvestigation(retry = false) {
    if (!this.combined || this.fetching || this.life.signal.aborted || (!this.retry.hidden && !retry)) return;
    this.fetching = true;
    this.retry.hidden = true;
    if (!this.pulse) this.stageStatus.textContent = "Loading investigation…";
    try {
      const [{ createStage }, pulse] = await Promise.all([
        import("./hero-stage.js"), api("/api/dashboard/investigation", { signal: this.life.signal }),
      ]);
      if (this.life.signal.aborted || !this.combined) return;
      if (!Array.isArray(pulse?.graph?.nodes) || !Array.isArray(pulse?.graph?.edges) || !Array.isArray(pulse.arcs)) {
        throw new Error("The investigation response was incomplete. Please try again.");
      }
      if (!this.composite) {
        this.composite = createStage(this.combinedStage, { onSelect: selection => this.showCase(selection) });
        this.composite.mode(investigationViewMode);
      }
      this.pulse = pulse;
      this.renderInvestigation();
    } catch (error) {
      if (!this.life.signal.aborted) {
        this.stageStatus.textContent = `Investigation unavailable: ${error.message}`;
        this.retry.hidden = false;
      }
    } finally {
      this.fetching = false;
    }
  }

  setSeverities(severities) {
    if (this.severities === severities) return;
    this.severities = severities;
    this.renderInvestigation();
  }

  renderInvestigation() {
    if (!this.composite || !this.pulse) return;
    const pulse = investigationForView(this.pulse, this.severities);
    this.composite.data(pulse);
    this.overviewText = `${pulse.arcs.length} routes · ${pulse.graph.nodes.length} graph nodes`;
    this.nextCase.disabled = !pulse.graph.nodes.some(n => n.type === "incident");
    this.showCase(this.composite.selection());
  }

  showCase({ incident, city }) {
    this.stageStatus.textContent = city || this.overviewText;
    this.caseLink.hidden = incident == null;
    if (incident != null) {
      this.caseLink.href = `#incidents/${incident}`;
      this.caseLink.textContent = `Incident #${incident}`;
    }
  }

  mode(globe) {
    this.wantGlobe = globe;
    this.refreshMode();
  }

  async load() {
    this.loading = true;
    const signal = this.life.signal;
    let gl, handedOff = false;
    try {
      const surface = document.createElement("canvas");
      gl = surface.getContext("webgl2", { alpha: true, antialias: true, powerPreference: "low-power" });
      if (!gl) throw Error("WebGL 2 unavailable");
      const { createOrbit } = await import("./orbit.js");
      if (signal.aborted || this.combined || !this.wantGlobe || !this.near) return;
      handedOff = true;
      this.orbit = await createOrbit(this.stage, gl, {
        select: city => this.select(city),
        drag: () => { this.running = false; this.select(null); this.refreshMode(); },
        lost: () => this.fallback(),
        overheadChanged: on => this.overheadButton.setAttribute("aria-pressed", String(on)),
        signal,
      });
      if (signal.aborted) { this.orbit.dispose(); return; }
      this.orbit.data(this.rows, this.hq);
      if (this.selected) { this.orbit.fly(this.selected); this.orbit.highlight(this.selected.city); }
    } catch {
      if (!signal.aborted) this.fallback();
    } finally {
      if (!handedOff) gl?.getExtension("WEBGL_lose_context")?.loseContext();
      this.loading = false;
      if (!signal.aborted) this.refreshMode();
    }
  }

  overhead() {
    const on = this.overheadButton.getAttribute("aria-pressed") !== "true";
    if (on) { this.running = false; this.select(null); }
    this.orbit?.overhead(on);
    this.refreshMode();
  }

  fallback() {
    this.failed = true;
    this.orbit?.dispose();
    this.orbit = null;
    this.refreshMode();
  }

  refreshMode() {
    const allowed = !this.failed;
    this.active = !!(!this.combined && this.orbit && this.wantGlobe && allowed);
    const flat = !this.wantGlobe || !allowed;
    this.card.dataset.mode = flat ? "2d" : (this.active ? "3d" : "loading");
    this.flatButton.setAttribute("aria-pressed", String(flat));
    this.globeButton.setAttribute("aria-pressed", String(!flat));
    this.globeButton.disabled = !allowed;
    this.globeButton.title = this.failed ? "3D view unavailable on this device" : "Orbital globe";
    this.motionButton.hidden = !this.active || this.motion.matches;
    this.zoomControls.hidden = !this.active;
    this.motionButton.textContent = this.running ? "Pause orbit" : "Resume orbit";
    this.motionButton.title = this.motionButton.textContent;
    this.motionButton.dataset.running = String(this.running);
    this.stage.querySelector(".orbit-bearing").hidden = !this.active;
    this.orbit?.state(this.active && this.near && !document.hidden, this.running, this.motion.matches);
    if (!this.combined && allowed && this.wantGlobe && this.near && !document.hidden && !this.orbit && !this.loading) this.load();
  }

  select(city) {
    this.selected = this.rows.find(r => r.city === city) || null;
    if (this.selected) {
      this.running = false;
      this.orbit?.fly(this.selected);
    }
    this.orbit?.highlight(this.selected?.city);
    this.paintDetail();
    this.refreshMode();
  }

  update(rows, hq, unknown) {
    this.rows = rows;
    this.hq = hq;
    this.selected = rows.find(r => r.city === this.selected?.city) || null;
    this.orbit?.data(rows, hq);
    this.orbit?.highlight(this.selected?.city);
    // Reconcile by city so a data refresh never replaces a focused source.
    const old = new Map([...this.list.querySelectorAll("button")].map(b => [b.dataset.city, b]));
    rows.forEach((r, i) => {
      let button = old.get(r.city);
      if (!button) {
        button = el("button", { class: "ms-row", type: "button", "data-city": r.city },
          el("i", { class: `dot sev-${r.sev}` }), el("span", { class: "ms-city" }, r.city), el("b", { class: "ms-n" }));
      }
      old.delete(r.city);
      button.firstChild.className = `dot sev-${r.sev}`;
      button.lastChild.textContent = fmtN(r.events);
      button.setAttribute("aria-label", `${r.city} to ${hq.city}, ${r.events} events, ${r.ips} source IPs, ${r.sev} severity`);
      if (this.list.children[i] !== button) this.list.insertBefore(button, this.list.children[i] || null);
    });
    old.forEach(b => b.remove());
    this.list.querySelector(".orbit-empty")?.remove();
    if (!rows.length) this.list.append(el("p", { class: "orbit-empty" }, hq ? "No mapped sources" : "Locating sources…"));
    this.card.querySelector("#map-count").textContent = hq ? String(rows.length) : "—";
    this.card.querySelector("#map-unknown").textContent = `${unknown} no geo entry`;
    this.paintDetail();
  }

  paintDetail() {
    const r = this.selected;
    this.list.querySelectorAll("button").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.city === r?.city)));
    this.stage.querySelectorAll(".mk").forEach(g => g.classList.toggle("is-selected", g.dataset.city === r?.city));
    if (!this.hq) { this.detail.textContent = "Awaiting HQ location"; this.detailKey = null; return; }
    const signature = JSON.stringify([r, this.hq.city]);
    if (signature === this.detailKey) return;
    this.detailKey = signature;
    this.detail.replaceChildren(el("span", { class: "orbit-caption" }, r ? "Selected source" : "Destination"),
      el("strong", {}, r?.city || this.hq.city),
      ...(r ? [el("span", {}, `${r.events} events · ${r.ips} ${r.ips === 1 ? "IP" : "IPs"} · ${r.sev}`)] : []));
  }

  tick(now, rate, last) {
    this.card.querySelector("#map-rate").textContent = fmtN(rate);
    this.card.querySelector("#map-clock").textContent = now.toISOString().slice(11, 19);
    const node = this.card.querySelector("#map-last");
    node.textContent = last ? clock(last) : "—";
    node.title = last || "No event timestamp";
    node.setAttribute("aria-label", node.title);
  }

  dispose() {
    clearTimeout(this.hover);
    this.composite?.dispose();
    this.life.abort();
    this.observer.disconnect();
    this.orbit?.dispose();
  }
}
