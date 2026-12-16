import { observeCanvasSize } from "./canvas-size.js";
import { galaxyGroups } from "./graph-galaxy.js";
import { createSpaceMap } from "./graph-space.js";
import { limitCenter } from "./graph-camera.js";

// An evidence graph is a snapshot. All geometry is local; ids and detail pivots come from the API.
const Graph = (() => {
  const types = {
    incident: { name: "Incident", plural: "Incidents", color: "#bb99ff" },
    alert: { name: "Alert", plural: "Alerts", color: "#ffbd66" },
    host: { name: "Host", plural: "Hosts", color: "#5ce3ee" },
    user: { name: "User", plural: "Users", color: "#72eab1" },
    src_ip: { name: "Source IP", plural: "Source IPs", color: "#75aaff" },
  };
  const severityColor = { critical: "#ff806f", high: "#ffac61", medium: "#f5db78", low: "#93b9ff", info: "#afc1d5" };
  const TURN = Math.PI * 2 / 110000;  // one turn in just under two minutes
  const VOYAGE = 1 / 95000;           // a star takes this long to pass the viewer
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const cap = (s) => s[0].toUpperCase() + s.slice(1);
  let dispose = null;

  async function open(before, { incident } = {}) {
    const request = new AbortController();
    dispose = () => request.abort();
    const url = before ? "/api/graph?before=" + encodeURIComponent(before) : "/api/graph";
    const data = await readView("graph", async () => {
      const page = await api(url, { signal: request.signal });
      if (!Array.isArray(page?.nodes) || !Array.isArray(page?.edges)) {
        throw new Error("The graph response was incomplete. Please try again.");
      }
      return page;
    });
    if (!data || request.signal.aborted) return;
    const nodes = data.nodes.map((n) => ({
      ...n, color: n.type === "alert" ? severityColor[n.severity] : types[n.type].color,
      caption: n.type === "incident" ? `Incident ${n.ref}` : n.type === "alert" ? (n.techniques?.[0] || `Alert ${n.ref}`) : n.label,
    }));
    const edges = data.edges.map((e) => ({ ...e, a: nodes[e.source], b: nodes[e.target] }));
    const groups = galaxyGroups(nodes, edges);
    const space = createSpaceMap(groups, edges);
    const cameraKey = "wp.graph.a";
    let activeGroups = [], starCount = 0, focusStart = 0;
    const shownTypes = new Set(Object.keys(types));
    let severity = "all", visible = [], links = [], selected = null, neighborhood = new Set();
    let width = 0, height = 0, zoom = 1, scale = 1, bounds, cx = 0, cy = 0;
    let frame = 0, stopSizing, drag = null, holdTimer = 0;
    let onScreen = false, elapsed = 0, previous = null;
    let speed = 0, sky = 0, dirty = true, painted = 0;
    let lastTap = null, followingFit = true, flight = null, locked = null;
    const pointers = new Map(), controller = new AbortController(), signal = controller.signal;
    const mobile = matchMedia("(max-width: 760px)");
    // Tablets and touch laptops are wider than the phone layout but still have no hover click.
    const coarse = matchMedia("(hover: none), (pointer: coarse)");
    const canvas = el("canvas", { class: "graph-canvas", tabindex: "0", role: "group",
      "aria-description": "Tap or use arrow keys to inspect. Shift and arrow keys pan. Drag a star to pin it. Space toggles a pin. Double-click to unpin and fit.",
      "aria-label": "Investigation graph. Use the arrow keys to inspect nodes and Enter to open details." });
    const ctx = canvas.getContext("2d");
    const tip = el("div", { class: "graph-tip", hidden: true, role: "status" });
    const empty = el("div", { class: "graph-empty", hidden: true });
    const counts = el("div", { class: "graph-counts", "aria-live": "polite" });
    const zoomText = el("output", { "aria-label": "Zoom level" });
    const stage = el("div", { class: "graph-stage" }, canvas, tip, empty);
    const sharedNote = el("span", { class: "space-shared" });
    stage.append(el("div", { class: "space-caption" }, el("b", {}, "Spiral galaxies"), sharedNote));
    const chip = (text, action, attrs = {}) => el("button", { type: "button", onclick: action, ...attrs }, text);
    const zoomBy = (factor) => zoomAt(width / 2, height / 2, factor);
    const camera = el("div", { class: "graph-camera", role: "group", "aria-label": "Graph camera" },
      chip("−", () => zoomBy(1 / 1.25), { "aria-label": "Zoom out" }), zoomText,
      chip("+", () => zoomBy(1.25), { "aria-label": "Zoom in" }),
      chip("Fit", () => { locked = null; select(null); fit(); }, { class: "graph-fit", "aria-label": "Fit graph to screen" }));
    const typeButtons = Object.entries(types).map(([key, t]) => {
      const count = nodes.filter((n) => n.type === key).length;
      return chip([el("i", { class: `graph-symbol symbol-${key}`, "aria-hidden": "true" }), t.plural,
        el("small", {}, count)], () => {
        if (shownTypes.has(key)) shownTypes.delete(key); else shownTypes.add(key);
        update();
      }, { class: "graph-type", "data-type": key, "aria-label": t.plural });
    });
    const severities = ["all", ...Object.keys(severityColor)];
    const severityButtons = severities.map((s) => chip(cap(s), () => { severity = s; update(); },
      { class: "graph-level", "data-level": s }));
    const filterState = el("small", { class: "graph-filter-state" });
    const results = el("div", { class: "graph-results" });
    const search = el("input", { type: "search", placeholder: "Find a node", "aria-label": "Find a node",
      autocomplete: "off", oninput: searchNodes });
    const sharedList = el("div", { class: "space-bridges" });
    const key = el("details", { class: "graph-key", open: !mobile.matches },
      el("summary", {}, "Filters & legend", filterState),
      el("div", { class: "graph-key-body" },
        el("div", { class: "graph-search" }, search, results),
        el("p", { class: "graph-cloud-key" }, el("i", { "aria-hidden": "true" }), "Each colour marks an incident. Small groups of the same colour hold linked evidence. Faint grey stars are unassigned."),
        el("h2", {}, "Node types"), el("div", { class: "graph-types" }, typeButtons),
        el("h2", {}, "Severity"), el("div", { class: "graph-levels" }, severityButtons),
        sharedList,
        el("h2", {}, "Connections"), el("ul", { class: "graph-lines" },
          [["focus", "Point or tap for direct links"], ["bridge", "Arc for shared evidence"]].map(
            ([k, name]) => el("li", {}, el("i", { class: `line-${k}` }), name)))));
    const desk = el("section", { class: "graph-desk graph-space", "aria-labelledby": "graph-title" },
      el("header", { class: "graph-head" }, el("div", {}, el("h1", { id: "graph-title" }, "Investigation graph"),
        el("p", {}, "Explore the evidence connecting alerts, entities and incidents.")), counts),
      el("div", { class: "graph-workspace" }, el("div", { class: "graph-map" }, stage,
        el("footer", { class: "graph-footer" }, el("span", { class: "graph-hint" },
          mobile.matches ? "Tap to inspect · Pinch to zoom" : "Point for links · Click to inspect"), camera)), key),
      data.limited || before ? el("p", { class: "graph-limit" }, "Showing a sample of alert evidence. ",
        data.next_before ? el("a", { href: "#graph/" + data.next_before }, "Older alerts") : null,
        before ? [" ", el("a", { href: "#graph" }, "Latest alerts")] : null) : null);
    render(desk);

    let labelOrder = [];
    function update() {
      const matches = new Set(nodes.filter((n) => n.severity === severity));
      // Entities have no severity of their own. Keep the evidence of matching alerts.
      if (severity !== "all") {
        for (const e of edges) if (e.type === "evidence" && matches.has(e.a)) matches.add(e.b);
      }
      visible = nodes.filter((n) => shownTypes.has(n.type) && (severity === "all" || matches.has(n)));
      const included = new Set(visible);
      links = edges.filter((e) => included.has(e.a) && included.has(e.b));
      activeGroups = groups.filter(group => {
        group.shown = group.members.filter(n => included.has(n));
        return group.shown.length;
      });
      space.layout(activeGroups, width, height);
      const shared = space.shared.filter(([n]) => included.has(n));
      sharedNote.textContent = shared.length === 1 ? "Shared: " + shared[0][0].label :
        shared.length ? shared.length + " shared entities" : "No shared entities in view";
      sharedList.replaceChildren();
      if (shared.length) {
        sharedList.append(el("h2", {}, "Shared entities"), ...shared.map(([n]) => chip(n.label, () => {
          if (mobile.matches) key.open = false;
          resize(); focusNode(n, coarse.matches);
        })));
      }

      for (const n of visible) n.degree = 0;
      for (const e of links) { e.a.degree++; e.b.degree++; }
      // Prefer identifiable entities and incident hubs as labels compete for space.
      labelOrder = [...visible].sort((a, b) => (b.type === "incident") - (a.type === "incident") ||
        (a.type === "alert") - (b.type === "alert") || b.degree - a.degree);
      for (const b of typeButtons) b.setAttribute("aria-pressed", String(shownTypes.has(b.dataset.type)));
      for (const b of severityButtons) b.setAttribute("aria-pressed", String(b.dataset.level === severity));
      const count = (v, singular) => el("span", {}, el("b", {}, v), ` ${singular}${v === 1 ? "" : "s"}`);
      counts.replaceChildren(count(visible.length, "node"), count(links.length, "link"));
      const filters = [];
      if (severity !== "all") filters.push(cap(severity));
      if (shownTypes.size !== typeButtons.length) filters.push(`${shownTypes.size}/${typeButtons.length} types`);
      filterState.textContent = filters.join(" · ");
      empty.hidden = !!visible.length;
      empty.textContent = nodes.length ? "No matching stars. Try another severity or turn on more node types." : "No alerts yet. Detected alerts and their evidence will appear here.";
      locked = null;
      select(null);
      searchNodes(); fit();
    }

    function searchNodes() {
      const query = search.value.trim().toLowerCase();
      results.replaceChildren();
      if (!query) return;
      const matches = labelOrder.filter(n => [n.label, n.title, n.caption, n.ref, n.rule]
        .some(value => value != null && String(value).toLowerCase().includes(query)));
      for (const n of matches.slice(0, 8)) {
        results.append(chip([el("small", {}, types[n.type].name, n.ref ? ` #${n.ref}` : ""),
          n.title || n.label], (ev) => {
          if (mobile.matches) key.open = false;
          canvas.focus({ preventScroll: true }); stage.scrollIntoView({ block: "nearest" });
          resize(); focusNode(n, ev.pointerType === "touch");
        }));
      }
      if (!matches.length) results.append(el("small", { role: "status" }, "No matching nodes."));
    }

    function focusNode(n, viaTouch) {
      locked = n; select(n, viaTouch); followingFit = false;
      flight = { n, x: cx, y: cy, zoom, start: elapsed, endZoom: Math.min(bounds.maxZoom, Math.max(zoom, 2)) };
      requestDraw();
    }

    function setZoom(value) {
      zoom = value;
      const label = `${Math.round(zoom * 100)}%`;
      if (zoomText.textContent !== label) zoomText.textContent = label;
    }

    function fit() {
      flight = null; followingFit = true;
      bounds = { left: 0, right: width, top: 0, bottom: height, scale: 1, maxZoom: 8 };
      scale = bounds.scale;
      cx = (bounds.left + bounds.right) / 2; cy = (bounds.top + bounds.bottom) / 2;
      setZoom(1); requestDraw();
    }

    function constrain() {
      const center = limitCenter(bounds, visible, width, height, zoom, cx, cy);
      cx = center.x; cy = center.y;
    }

    function pan(dx, dy) {
      followingFit = false; flight = null;
      cx -= dx / (scale * zoom); cy -= dy / (scale * zoom);
      constrain(); requestDraw();
    }

    function resize(w = stage.clientWidth, h = stage.clientHeight, dpr = Math.min(window.devicePixelRatio || 1, 2)) {
      if (!w || !h) return;
      const layoutChanged = width !== w || height !== h;
      if (!layoutChanged && canvas.width === Math.round(w * dpr) && canvas.height === Math.round(h * dpr)) return;
      width = w; height = h;
      canvas.width = Math.round(width * dpr); canvas.height = Math.round(height * dpr);
      ctx.setTransform(canvas.width / width, 0, 0, canvas.height / height, 0, 0);
      if (!layoutChanged) { requestDraw(); return; }
      space.layout(activeGroups, width, height);
      starCount = Math.min(2600, Math.ceil(width * height / 260));
      fit();
    }

    function zoomAt(x, y, factor) {
      followingFit = false; flight = null;
      const next = clamp(zoom * factor, 1, bounds.maxZoom);
      cx += (x - width / 2) / scale * (1 / zoom - 1 / next);
      cy += (y - height / 2) / scale * (1 / zoom - 1 / next);
      setZoom(next); constrain(); requestDraw();
    }

    function select(n, viaTouch = false) {
      const needsTouchAction = n && viaTouch && !tip.querySelector("button");
      if (n === selected && !needsTouchAction) return;
      selected = n;
      if (n) focusStart = performance.now();
      neighborhood = new Set([n]);
      if (n) {
        for (const e of links) {
          if (e.a === n) neighborhood.add(e.b);
          if (e.b === n) neighborhood.add(e.a);
        }
        const homes = [...(space.owners.get(n) || [n.group])].filter(g => g.root.type === "incident");
        const name = types[n.type].name + (n.ref != null ? " #" + n.ref : "");
        const meta = [name, n.severity, ...homes.filter(g => g.root !== n).map(g => g.root.caption)];
        const info = el("div", { class: "graph-tip-info" },
          el("small", {}, meta.filter(Boolean).join(" · ")), el("strong", {}, n.title || n.label));
        if (!homes.length && n.type !== "incident") info.append(el("span", {}, "Unassigned evidence"));
        if (n.rule) info.append(el("span", {}, [n.rule, ...(n.techniques || [])].join(" · ")));
        const neighbors = [...neighborhood].filter(v => v !== n);
        const list = (title, items) => el("details", { class: "space-list", ontoggle: requestDraw },
          el("summary", {}, title), el("ul", {}, items.map(v => el("li", {},
            v.type === "alert" ? `Alert ${v.ref} · ${v.title || v.label}` : v.caption))));
        if (n.type === "incident") {
          const members = visible.filter(v => space.owners.get(v)?.has(n.group));
          if (members.length) info.append(list(members.length === 1 ? "1 entity" : `${members.length} entities`, members));
        }
        info.append(list(`${neighbors.length} connection${neighbors.length === 1 ? "" : "s"}`, neighbors));
        const action = mobile.matches || coarse.matches || viaTouch
          ? chip("Investigate", () => detail(n))
          : el("a", { class: "graph-detail", href: detailPath(n) }, "Investigate");
        tip.replaceChildren(action, info);
      }
      tip.hidden = !n;
      canvas.classList.toggle("over-node", !!n);
      requestDraw();
    }

    // The viewpoint travels slowly through a volume of stars while the sky wheels around it.
    function starField() {
      const reach = Math.hypot(width, height) / 2, roll = sky * 1.3;
      const c = Math.cos(roll), s = Math.sin(roll);
      for (let i = 1; i <= starCount; i++) {
        const h1 = Math.sin(i * 12.9898) * 43758.5453, h2 = Math.sin(i * 78.233) * 24634.6345, h3 = Math.sin(i * 39.425) * 15731.743;
        const depth = 1 - ((h3 - Math.floor(h3) + sky) % 1);   // 1 is far away, 0 is at the glass
        const r = reach * .5 * Math.sqrt(h1 - Math.floor(h1)) / (.3 + depth);
        const a = (h2 - Math.floor(h2)) * 6.2831853, u = Math.cos(a) * r, v = Math.sin(a) * r, close = 1 - depth;
        const x = width / 2 + u * c - v * s - cx * .12 * close;
        const y = height / 2 + u * s + v * c - cy * scale * .12 * close;
        if (x < -2 || x > width + 2 || y < -2 || y > height + 2) continue;
        const size = .85 + close * close * 1.9;
        ctx.globalAlpha = Math.min(1, close * 5, depth * 12) * (.42 + close * .55);
        ctx.fillStyle = i % 7 ? i % 3 ? "#c9dcf5" : "#e8f1ff" : "#f0d9c8";
        ctx.fillRect(x - size / 2, y - size / 2, size, size);
      }
      ctx.globalAlpha = 1;
    }

    // The discs turn like the dashboard globe, and hold still while someone is inspecting.
    // The sky behind them never stops.
    function drifting() {
      return !Motion.reduced.matches && !selected && !drag && !flight && zoom <= 1.4 && visible.length > 0;
    }

    function draw(time) {
      frame = 0;
      if (!width || !height || !onScreen || document.hidden) return;
      // Slow motion reads the same at 30 frames a second and costs half as much.
      if (!dirty && time - painted < 30) { requestDraw(true); return; }
      dirty = false; painted = time;
      const dt = previous === null ? 0 : time - previous;
      previous = time; elapsed += dt;
      const reduced = Motion.reduced.matches;
      if (flight) {
        const t = reduced ? 1 : clamp((elapsed - flight.start) / 460, 0, 1);
        const k = t * t * (3 - 2 * t);
        cx = flight.x + (flight.n.x - flight.x) * k; cy = flight.y + (flight.n.y - flight.y) * k;
        setZoom(clamp(flight.zoom + (flight.endZoom - flight.zoom) * k, 1, bounds.maxZoom));
        constrain(); if (t === 1) flight = null;
      }

      const step = Math.min(dt, 60);
      if (!reduced) sky += step * VOYAGE;
      speed = reduced ? 0 : speed + ((drifting() ? 1 : 0) - speed) * Math.min(1, step / 180);
      if (speed > .01) space.turn(space.angle - speed * step * TURN, width, height);

      ctx.clearRect(0, 0, width, height);
      starField();
      const focus = selected && !reduced ? clamp((time - focusStart) / 160, 0, 1) : 1;
      space.draw(ctx, { active: activeGroups, visible, links, selected, neighborhood, width, height, zoom, cx, cy, focus });
      if (selected) {
        const w = tip.offsetWidth, h = tip.offsetHeight;
        tip.style.left = (mobile.matches ? 8 : selected.px < width / 2 ? width - w - 12 : 12) + "px";
        tip.style.top = (selected.py < height / 2 ? Math.max(6, height - h - 9) : 9) + "px";
      }
      if (flight || focus < 1) requestDraw();
      else if (!reduced) requestDraw(true);
    }

    function requestDraw(drift) {
      if (drift !== true) dirty = true;
      if (!frame && onScreen && !document.hidden) frame = requestAnimationFrame(draw);
    }
    function hit(p) {
      let closest = null, dist = Infinity;
      for (const n of visible) {
        const d = Math.hypot(n.px - p.x, n.py - p.y);
        if (d < dist && d <= Math.max(n.r + 4, mobile.matches ? 15 : 10)) { closest = n; dist = d; }
      }
      return closest;
    }
    function point(ev) {
      const r = canvas.getBoundingClientRect();
      return { x: ev.clientX - r.left, y: ev.clientY - r.top };
    }
    function detailPath(n) {
      return n.type === "alert" || n.type === "incident" ? "#" + n.type + "s/" + n.ref
        : "#entity/" + n.type + "/" + encodeURIComponent(n.label);
    }
    function detail(n) {
      location.hash = detailPath(n);
    }
    function pinch() {
      const [a, b] = pointers.values();
      return { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, distance: Math.max(1, Math.hypot(a.x - b.x, a.y - b.y)) };
    }
    canvas.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0) return;
      canvas.classList.add("pointer-focus");
      flight = null;
      canvas.setPointerCapture(ev.pointerId);
      const p = point(ev); pointers.set(ev.pointerId, p);
      clearTimeout(holdTimer);
      if (pointers.size === 1) {
        drag = { start: p, node: hit(p), moved: false };
        if (ev.pointerType === "touch" && drag.node) holdTimer = setTimeout(() => {
          drag.inspected = true; select(drag.node, true);
        }, 420);
      }
      if (pointers.size === 2) { lastTap = null; drag = { pinch: pinch(), moved: true }; }
      locked = null; select(null);
    });
    canvas.addEventListener("pointermove", (ev) => {
      const p = point(ev), prev = pointers.get(ev.pointerId);
      if (!prev) { if (ev.pointerType !== "touch") select(locked || hit(p)); return; }
      pointers.set(ev.pointerId, p);
      if (pointers.size === 2) {
        const next = pinch(), old = drag.pinch;
        if (old) {
          pan(next.x - old.x, next.y - old.y);
          zoomAt(next.x, next.y, next.distance / old.distance);
        }
        drag.pinch = next; return;
      }
      if (pointers.size !== 1) return;
      if (!drag.moved && Math.hypot(p.x - drag.start.x, p.y - drag.start.y) < 4) return;
      clearTimeout(holdTimer); select(null);
      const from = drag.moved ? prev : drag.start;
      drag.moved = true;
      if (drag.node) {
        const x = clamp(p.x, 0, width), y = clamp(p.y, 0, height);
        drag.node.pinned = true; followingFit = false;
        drag.node.x = clamp(cx + (x - width / 2) / (scale * zoom), 6, width - 6);
        drag.node.y = clamp(cy + (y - height / 2) / (scale * zoom), 6, height - 6);
        drag.node.pinX = drag.node.x / width; drag.node.pinY = drag.node.y / height;
        requestDraw();
      } else pan(p.x - from.x, p.y - from.y);
    });
    function release(ev) {
      if (!pointers.delete(ev.pointerId)) return;
      clearTimeout(holdTimer);
      const releasedInPlace = ev.type === "pointerup" && !drag.moved;
      if (releasedInPlace && drag.inspected) locked = drag.node;
      const tap = releasedInPlace && !drag.inspected;
      const n = drag.node;
      drag = pointers.size ? { moved: true, pinch: pointers.size === 2 ? pinch() : null } : null;
      if (tap && ev.pointerType === "touch") {
        const p = point(ev);
        if (lastTap && n === lastTap.n && ev.timeStamp - lastTap.time < 400 &&
            Math.hypot(p.x - lastTap.x, p.y - lastTap.y) < 16) resetNode(n);
        else { lastTap = { ...p, n, time: ev.timeStamp }; locked = n; select(n, true); }
      } else if (tap && n) {
        locked = n;
        select(n);
      } else { lastTap = null; requestDraw(); }
    }
    function resetNode(n) {
      lastTap = null;
      if (n?.pinned) { n.pinned = false; space.layout(activeGroups, width, height); }
      locked = null; select(null); fit();
    }
    canvas.addEventListener("pointerup", release); canvas.addEventListener("pointercancel", release);
    canvas.addEventListener("lostpointercapture", release);
    canvas.addEventListener("dblclick", ev => resetNode(hit(point(ev))));
    canvas.addEventListener("pointerleave", () => { if (!drag && !mobile.matches) select(locked); });
    canvas.addEventListener("wheel", (ev) => {
      ev.preventDefault(); locked = null; select(null);
      const p = point(ev); zoomAt(p.x, p.y, Math.exp(-clamp(ev.deltaY, -200, 200) * 0.0025));
    }, { passive: false });
    canvas.addEventListener("keydown", (ev) => {
      canvas.classList.remove("pointer-focus");
      if (!visible.length) return;
      if (ev.key === "Enter" && selected) detail(selected);
      else if (ev.key === "Escape") { locked = null; select(null); }
      else if (ev.key === " " && selected) {
        selected.pinX = selected.x / width; selected.pinY = selected.y / height;
        selected.pinned = !selected.pinned;
        space.layout(activeGroups, width, height); requestDraw();
      } else if (["ArrowRight", "ArrowDown", "ArrowLeft", "ArrowUp"].includes(ev.key)) {
        if (ev.shiftKey) {
          pan(({ ArrowRight: -60, ArrowLeft: 60 })[ev.key] || 0, ({ ArrowDown: -60, ArrowUp: 60 })[ev.key] || 0);
          ev.preventDefault(); return;
        }
        const forward = ["ArrowRight", "ArrowDown"].includes(ev.key), i = visible.indexOf(selected);
        const next = visible[i < 0 ? 0 : (i + (forward ? 1 : -1) + visible.length) % visible.length];
        if (next.px < 20 || next.px > width - 20 || next.py < 20 || next.py > height - 20) fit();
        locked = next; select(next);
      } else return;
      ev.preventDefault();
    });
    canvas.addEventListener("blur", ev => {
      canvas.classList.remove("pointer-focus");
      if (!tip.contains(ev.relatedTarget)) { locked = null; select(null); }
    });
    mobile.addEventListener("change", () => { key.open = !mobile.matches; }, { signal });
    function wake() {
      previous = null;
      cancelAnimationFrame(frame); frame = 0; requestDraw();
    }
    Motion.reduced.addEventListener("change", wake, { signal });
    document.addEventListener("visibilitychange", wake, { signal });
    const intersection = new IntersectionObserver(([entry]) => { onScreen = entry.isIntersecting; wake(); });
    intersection.observe(stage);
    stopSizing = observeCanvasSize(stage, resize);
    dispose = () => {
      saveCamera(cameraKey, { scale: scale * zoom, cx, cy, fit: followingFit, severity, types: [...shownTypes] });
      onScreen = false; controller.abort(); stopSizing(); intersection.disconnect();
      clearTimeout(holdTimer); cancelAnimationFrame(frame);
    };
    // "← Graph" from a detail page comes back to the same filters and camera (this tab only).
    const saved = readCamera(cameraKey) || { ...readCamera("wp.graph"), fit: true };
    if (saved) {
      if (severities.includes(saved.severity)) severity = saved.severity;
      if (Array.isArray(saved.types)) for (const t of Object.keys(types)) if (!saved.types.includes(t)) shownTypes.delete(t);
    }
    // "Open full graph" from the dashboard names an incident: show it even if a saved filter hid it.
    const target = incident == null ? null : nodes.find(n => n.type === "incident" && n.ref === incident);
    if (target) {
      if (severity !== "all" && target.severity !== severity) severity = "all";
      shownTypes.add("incident");
    }
    update(); resize();
    if (target && bounds) focusNode(target);
    else if (saved && !saved.fit && bounds && [saved.scale, saved.cx, saved.cy].every(Number.isFinite)) {
      followingFit = false;
      cx = saved.cx; cy = saved.cy;
      setZoom(clamp(saved.scale / scale, 1, bounds.maxZoom)); constrain(); requestDraw();
    }
  }
  function readCamera(key) {
    try { return JSON.parse(sessionStorage.getItem(key) || "null"); } catch { return null; }
  }
  function saveCamera(key, value) {
    try { sessionStorage.setItem(key, JSON.stringify(value)); } catch { /* storage off: nothing to restore */ }
  }

  return { open, unmount() { if (dispose) dispose(); dispose = null; } };
})();

export const { open, unmount } = Graph;
