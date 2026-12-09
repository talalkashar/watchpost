// All stars with a bright core are API nodes, including stars in the outer clusters.
const tau = Math.PI * 2;
const palette = [191, 36, 271, 150, 332, 219];
const entity = n => n.type !== "alert" && n.type !== "incident";
const incident = g => g.root.type === "incident";
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));

function randomSource(seed) {
  let state = seed >>> 0;
  return () => ((state = (Math.imul(state, 1664525) + 1013904223) >>> 0) / 4294967296);
}

// Both the dust and the stars follow this inclined disc.
function spiral(body, f, arm, offset = 0) {
  const a = body.seed + arm * tau / body.arms + f * (body.arms === 3 ? 4.9 : 3.5) + offset;
  const x = f * Math.cos(a), y = f * Math.sin(a) * .66;
  const tilt = body.satellite ? .9 * Math.sin(body.seed) : .18 + .23 * Math.sin(body.seed);
  return [x * Math.cos(tilt) + y * Math.sin(tilt), y * Math.cos(tilt) - x * Math.sin(tilt)];
}

function dustTile(body, budget) {
  const c = document.createElement("canvas");
  c.width = c.height = body.radius > 180 ? 768 : body.radius > 55 ? 384 : 192;
  const ctx = c.getContext("2d"), rand = randomSource(body.seed + 29);
  const jitter = () => rand() + rand() + rand() - 1.5;
  ctx.setTransform(c.width / 2.4, 0, 0, c.height / 2.4, c.width / 2, c.height / 2);
  ctx.save(); ctx.scale(1, .78);
  const glow = ctx.createRadialGradient(0, 0, 0, 0, 0, 1.12);
  for (const [stop, alpha] of [[0,.73],[.045,.35],[.14,.16],[.42,.065],[1,0]]) {
    glow.addColorStop(stop, `hsl(${body.hue} 86% ${77 - stop * 35}% / ${alpha})`);
  }
  ctx.fillStyle = glow; ctx.fillRect(-1.2, -1.2, 2.4, 2.4); ctx.restore();
  const grain = clamp(Math.sqrt(9000 / budget), 1, 2.2);
  for (let i = 0; i < budget; i++) {
    const t = rand(), f = rand() ** .78;
    let [x, y] = spiral(body, f, i % body.arms, jitter() * (.22 + f * .18));
    if (t > .72 && t < .86 && body.sites.length) {
      const site = body.sites[i % body.sites.length];
      x = site[0] + jitter() * .095; y = site[1] + jitter() * .073;
    } else if (t >= .86) {
      const extent = t < .94 ? .19 : .82;
      x = jitter() * extent; y = jitter() * extent * .72;
    } else {
      x += jitter() * .033; y += jitter() * .025;
    }
    const light = rand() ** 2, size = (.0019 + light * .0048) * grain;
    ctx.fillStyle = `hsl(${body.hue + 18 * jitter()} 78% ${53 + 39 * light}% / ${.21 + .75 * light})`;
    ctx.fillRect(x, y, size, size);
  }
  return c;
}

// Small systems have room for an asymmetric composition. For a crowded map,
// recursively divide the available area by star count and reserve a title row.
function arrange(bodies, width, height) {
  if (!bodies.length) return;
  const portrait = height > width;
  if (bodies.length <= 5) {
    const anchors = portrait ? [[.46,.45],[.72,.80],[.82,.15],[.17,.77],[.17,.11]]
      : [[.40,.54],[.78,.30],[.16,.22],[.77,.77],[.16,.81]];
    if (bodies.length === 1) anchors[0] = [.5,.51];
    let unit = Math.min(width, height) * .072;
    for (const [i, b] of bodies.entries()) {
      const [fx, fy] = anchors[i];
      b.x = width * fx; b.y = height * fy;
      const room = Math.min(b.x - 7, width - b.x - 7, (b.y - 32) / .79, (height - b.y - 24) / .79);
      unit = Math.min(unit, room / b.weight);
      for (let j = 0; j < i; j++) {
        const a = bodies[j];
        const distance = Math.hypot(a.x - b.x, (a.y - b.y) / .79);
        unit = Math.min(unit, (distance - 12) / (a.weight + b.weight));
      }
    }
    for (const b of bodies) b.radius = Math.max(2, unit * b.weight);
    return;
  }
  function divide(items, x, y, w, h) {
    if (items.length === 1) {
      const b = items[0], head = Math.min(32, h * .35);
      b.x = x + w / 2; b.y = y + (h + head) / 2;
      b.titleY = y + 14; b.cellWidth = w;
      b.radius = Math.max(2, Math.min(w * .44, (h - head) * .54));
      b.x += Math.sin(b.seed) * Math.max(0, w / 2 - b.radius - 5) * .55;
      b.y += Math.cos(b.seed) * Math.max(0, (h - head) / 2 - b.radius * .8 - 5) * .4;
      return;
    }
    const area = b => b.weight ** 1.6;
    const total = items.reduce((sum, b) => sum + area(b), 0);
    let i = 1, sum = area(items[0]);
    while (i < items.length - 1 && sum + area(items[i]) / 2 < total / 2) sum += area(items[i++]);
    const f = sum / total;
    if (w > h * 1.15) {
      divide(items.slice(0,i), x,y,w*f,h); divide(items.slice(i), x+w*f,y,w*(1-f),h);
    } else {
      divide(items.slice(0,i), x,y,w,h*f); divide(items.slice(i), x,y+h*f,w,h*(1-f));
    }
  }
  divide(bodies, 6, 6, width - 12, height - 32);
}

function starSprite(n, hue, loose) {
  const c = document.createElement("canvas"); c.width = c.height = 96;
  const ctx = c.getContext("2d");
  ctx.translate(48, 48);
  const halo = ctx.createRadialGradient(0,0,0,0,0,48);
  halo.addColorStop(0, "#fff");
  halo.addColorStop(.17, `hsl(${hue} 90% 82% / .91)`);
  halo.addColorStop(.36, `hsl(${hue} 86% 64% / .24)`);
  halo.addColorStop(.65, `hsl(${hue} 80% 60% / .055)`);
  halo.addColorStop(1, "transparent");
  ctx.fillStyle = halo; ctx.fillRect(-48,-48,96,96);
  if (n.type === "incident") {
    ctx.save(); ctx.rotate(.22); ctx.fillStyle = "#dffbffb0";
    for (let i = 0; i < 4; i++) {
      ctx.beginPath(); ctx.moveTo(-1.35,0); ctx.lineTo(0,i % 2 ? 21 : 32);
      ctx.lineTo(1.35,0); ctx.fill(); ctx.rotate(tau / 4);
    }
    ctx.restore();
  }
  ctx.fillStyle = loose ? "#b6c6d1" : n.color;
  ctx.beginPath();
  if (n.type === "src_ip") ctx.rect(-6,-6,12,12);
  else if (n.type === "alert" || n.type === "host") {
    const sides = n.type === "alert" ? 4 : 6;
    for (let i = 0; i < sides; i++) {
      const a = i * tau / sides - tau / 4;
      ctx.lineTo(Math.cos(a) * 8.5, Math.sin(a) * 8.5);
    }
    ctx.closePath();
  } else ctx.arc(0,0,8,0,tau);
  ctx.fill(); ctx.fillStyle = "#f4fcff";
  ctx.beginPath(); ctx.arc(0,0,n.type === "incident" ? 7.5 : 4,0,tau); ctx.fill();
  return c;
}

export function createSpaceMap(groups, edges) {
  const owners = new Map(), witnesses = new Map(), sprites = new Map();
  for (const {type,a,b} of edges) if (type === "evidence") {
    if (!witnesses.has(b)) witnesses.set(b, []);
    witnesses.get(b).push(a);
    if (incident(a.group)) {
      if (!owners.has(b)) owners.set(b, new Set());
      owners.get(b).add(a.group);
    }
  }
  // An entity linked to an incident and an unassigned alert still has an incident home.
  for (const [n, homes] of owners) if (!incident(n.group)) {
    n.group.members = n.group.members.filter(m => m !== n);
    n.group = homes.values().next().value; n.group.members.push(n);
  }
  const cases = groups.filter(incident).sort((a,b) => a.root.ref - b.root.ref);
  const usedHues = [], spacing = Math.min(24, 180 / cases.length);
  for (const g of cases) {
    const index = Math.max(0, (g.root.ref ?? g.root.id) - 1);
    let hue = (palette[index % palette.length] + Math.floor(index / palette.length) * 19) % 360;
    while (usedHues.some(h => Math.min(Math.abs(h-hue), 360-Math.abs(h-hue)) < spacing)) {
      hue = (hue + 137) % 360;
    }
    usedHues.push(hue); g.hue = hue;
  }
  const shared = [...owners].filter(([, homes]) => homes.size > 1);
  let bodies = [], tiles = new Map();
  function layout(active, width, height) {
    if (!width || !height) return;
    bodies = [];
    const loose = [], seen = new Set(active.flatMap(g => g.shown));
    const satelliteSlots = Math.max(0, 5 - active.filter(incident).length);
    const bodyFor = (g, core, members, count, satellite) => {
      const seed = satellite ? (Math.imul(core.id + 1, 2654435761) >>> 0) % 104729 : g.seed;
      const hue = g.hue + (satellite ? Math.sin(seed) * 13 : 0);
      const weight = (satellite ? .60 : 1) * Math.sqrt(3 + count);
      const b = { g, core, members, seed, hue, satellite, weight, arms: satellite ? 1 + core.id % 2 : g.alerts <= 3 ? 2 : 3 };
      bodies.push(b);
    };
    for (const g of active) {
      if (!incident(g)) { loose.push(...g.shown); continue; }
      g.alerts = g.shown.filter(n => n.type === "alert").length;
      g.entities = [...owners].filter(([n, homes]) => seen.has(n) && homes.has(g)).length;
      const main = new Set(g.shown.filter(n => n !== g.root));
      // Resolve the brightest outer knots into real entity/alert neighborhoods.
      const candidates = [...main].filter(n => entity(n) && witnesses.has(n))
        .sort((a,b) => witnesses.get(b).length - witnesses.get(a).length || a.id - b.id);
      let satellites = 0;
      for (const n of candidates) {
        if (satellites >= Math.min(satelliteSlots, 3, Math.floor(g.alerts / 9))) break;
        const stars = witnesses.get(n).filter(a => main.has(a)).slice(0, 2 + satellites);
        if (stars.length < 2) continue;
        main.delete(n); stars.forEach(a => main.delete(a));
        bodyFor(g, n, stars, stars.length, true); satellites++;
      }
      bodyFor(g, g.root, [...main], g.alerts + g.entities, false);
    }
    bodies.sort((a,b) => b.weight - a.weight || a.seed - b.seed);
    arrange(bodies, width, height);
    const nextTiles = new Map();
    function place(n, x, y) {
      n.x = n.pinned ? clamp(n.pinX * width, 0, width) : x;
      n.y = n.pinned ? clamp(n.pinY * height, 0, height) : y;
    }
    const totalWeight = bodies.reduce((s,b) => s + b.weight, 0);
    for (const b of bodies) {
      if (!b.satellite) { b.g.x = b.x; b.g.y = b.y; }
      place(b.core, b.x, b.y); b.core.hue = b.hue; b.core.depth = b.satellite ? .86 : 1;
      const rand = randomSource(b.seed);
      for (let j = b.members.length - 1; j > 0; j--) {
        const k = Math.floor(rand() * (j + 1));
        [b.members[j], b.members[k]] = [b.members[k], b.members[j]];
      }
      b.sites = b.members.map((n,j) => {
        const f = Math.sqrt((Math.floor(j / b.arms) + .52 + rand() * .24) / Math.ceil(b.members.length / b.arms)) * .95;
        const site = spiral(b, f, j % b.arms, (rand() - .5) * .26);
        place(n, b.x + site[0] * b.radius, b.y + site[1] * b.radius); n.hue = b.hue; n.depth = b.satellite ? .74 : 1;
        return site;
      });
      const budget = Math.min(18000, Math.round(32000 * b.weight / totalWeight));
      const key = [b.core.id, Math.round(b.radius), budget, ...b.members.map(n => n.id)].join("/");
      b.tile = tiles.get(key) || dustTile(b, budget); nextTiles.set(key, b.tile);
    }
    tiles = nextTiles;
    // Best of a few seeded sites keeps unassigned stars apart and outside the discs.
    const field = [];
    for (const n of loose) {
      const rand = randomSource(n.id * 701 + 47);
      let best = -Infinity, x, y;
      for (let i = 0; i < 30; i++) {
        const px = 12 + rand() * (width - 24), py = 16 + rand() * (height - 48);
        const clearance = Math.min(...bodies.map(b => Math.hypot(px-b.x,(py-b.y)/.76) - b.radius - 20),
          ...field.map(m => Math.hypot(px-m.x,py-m.y)), 70);
        if (clearance > best) { best = clearance; x = px; y = py; }
      }
      place(n, x,y); n.hue = 210; n.depth = .84; field.push(n);
    }
  }

  function draw(ctx, {active, visible, links, selected, neighborhood, width, height, zoom, cx, cy, focus}) {
    const X = x => width / 2 + (x - cx) * zoom, Y = y => height / 2 + (y - cy) * zoom;
    const seen = new Set(visible), pairs = new Set();
    ctx.save();
    for (const [n, homes] of shared) {
      if (!seen.has(n)) continue;
      const present = [...homes].filter(g => active.includes(g));
      for (let i = 0; i < present.length; i++) for (const b of present.slice(i+1)) {
        const a = present[i], key = [a.seed,b.seed].sort().join("/");
        if (pairs.has(key)) continue;
        pairs.add(key);
        const ax = X(a.root.x), ay = Y(a.root.y), bx = X(b.root.x), by = Y(b.root.y);
        ctx.beginPath(); ctx.moveTo(ax,ay);
        ctx.quadraticCurveTo((ax+bx)/2 + (by-ay)*.18, (ay+by)/2 - (bx-ax)*.18, bx,by);
        ctx.strokeStyle = shared.length > 4 ? "#adc6d952" : "#adc6d982"; ctx.lineWidth = 1; ctx.stroke();
      }
    }
    for (const b of bodies) {
      const size = b.radius * zoom * 2.4;
      ctx.globalAlpha = (b.satellite ? .77 : 1) * (selected ? 1 - .55 * focus : 1);
      ctx.drawImage(b.tile, X(b.x)-size/2, Y(b.y)-size/2, size,size);
    }
    for (const n of visible) {
      n.px = X(n.x); n.py = Y(n.y);
      const base = n.type === "incident" ? 4.8 : entity(n) ? 2.3 + Math.min(1.8, Math.sqrt(witnesses.get(n)?.length || 0) * .36) : 2.5;
      n.r = base * n.depth * clamp(Math.min(width,height) / 565, .90, 1.7) * Math.min(1.7, Math.sqrt(zoom));
    }
    if (selected) {
      ctx.globalAlpha = focus; ctx.strokeStyle = "#d1e9f79c"; ctx.lineWidth = .95; ctx.beginPath();
      for (const {a,b} of links) if (a === selected || b === selected) {
        ctx.moveTo(a.px,a.py); ctx.lineTo(b.px,b.py);
      }
      ctx.stroke();
    }
    for (const n of visible) {
      const loose = !incident(n.group), lit = selected && neighborhood.has(n);
      ctx.globalAlpha = selected && !lit ? 1 - .78 * focus : loose && !lit ? .59 : 1;
      const id = [n.type,n.hue,n.color,loose].join("/");
      if (!sprites.has(id)) sprites.set(id, starSprite(n, n.hue, loose));
      const half = n.r * (loose ? 4 : 5.3);
      ctx.drawImage(sprites.get(id), n.px-half,n.py-half,half*2,half*2);
      if (n.pinned || n === selected || owners.get(n)?.size > 1) {
        ctx.beginPath(); ctx.arc(n.px,n.py,n.r+4,0,tau);
        ctx.strokeStyle = n === selected ? "#d0f3ff" : "#b1a6d5"; ctx.stroke();
      }
    }
    ctx.globalAlpha = 1;
    ctx.font = (width > 1500 ? 13 : 11) + "px ui-monospace, Menlo, monospace";
    const boxes = [], compact = width * height * zoom * zoom / Math.max(1,bodies.length) < 21000;
    function label(title, subtitle, x, y, radius, color, side = false, titleY) {
      const limit = Math.min(width - 20, 320);
      if (ctx.measureText(title).width > limit) {
        let prefix = "";
        for (const char of title) {
          if (ctx.measureText(prefix + char + "…").width > limit) break;
          prefix += char;
        }
        title = prefix + "…";
      }
      const w = Math.max(ctx.measureText(title).width, ctx.measureText(subtitle).width) + 6;
      const left = clamp(side ? x + radius + 6 : x - w/2, 5, width - w - 5);
      const above = titleY ?? y - radius * .68 - (subtitle ? 18 : 7);
      const below = y + radius * .76 + 14;
      const rows = subtitle ? 2 : 1;
      for (const base of side ? [y-5, y+14] : [above, above - 12, above - 24, below, below + 18]) {
        const top = base - 12, bottom = base + (rows-1)*16 + 3;
        if (top < 3 || bottom > height-26 || boxes.some(([mx,my,mw]) =>
          left < mx+mw/2+3 && left+w > mx-mw/2-3 && base < my+16 && base+(rows-1)*16 > my-16)) continue;
        if (visible.some(n => n.px+n.r+2 > left && n.px-n.r-2 < left+w && n.py+n.r > top && n.py-n.r < bottom)) continue;
        for (const [i,line] of [title,subtitle].slice(0,rows).entries()) {
          const baseline = base + i*16;
          const textX = side ? left + 3 : left + (w - ctx.measureText(line).width) / 2;
          ctx.lineWidth = 3; ctx.strokeStyle = "#071018"; ctx.strokeText(line,textX,baseline);
          ctx.fillStyle = i ? "#acbac5" : color; ctx.fillText(line,textX,baseline);
          boxes.push([left+w/2,baseline,w]);
        }
        return true;
      }
      return false;
    }
    for (const b of bodies) {
      if (b.satellite) continue;
      const x = X(b.x), y = Y(b.y), r = b.radius * zoom, g = b.g;
      if (x+r < 0 || x-r > width || y+r < 0 || y-r > height) continue;
      const count = `${g.alerts} alert${g.alerts === 1 ? "" : "s"} · ${g.entities} entit${g.entities === 1 ? "y" : "ies"}`;
      const ink = `hsl(${g.hue} 84% 77%)`;
      const title = g.root.caption.toUpperCase();
      const titleY = b.titleY == null ? undefined : Y(b.titleY);
      if (!compact && label(title,count,x,y,r,ink)) continue;
      const short = compact && ctx.measureText(title).width + 12 > (b.cellWidth || width) * zoom;
      label(short ? "#" + g.root.ref : title,"",x,y,r,ink,false,titleY);
    }
    for (const b of bodies) if (b.satellite && (!selected || neighborhood.has(b.core))) {
      if (X(b.x) >= 0 && X(b.x) <= width) label(b.core.caption,"", X(b.x),Y(b.y),b.radius*zoom, "#a7c1cb");
    }
    if (selected || zoom > 1.4) for (const n of visible) {
      if (!entity(n) || selected && !neighborhood.has(n) || bodies.some(b => b.core === n)) continue;
      if (n.px < 3 || n.px > width-3) continue;
      label(n.caption,"",n.px,n.py,n.r,"#d5e5ec",true);
    }
    ctx.canvas.dataset.labels = JSON.stringify(boxes);
    ctx.restore();
  }
  return { shared, owners, layout, draw };
}
