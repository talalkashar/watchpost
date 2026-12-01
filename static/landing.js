// Signed-out live landing. start() resolves false when the server has no public demo (SIEM_PUBLIC_DEMO unset),
// and the caller shows the ordinary sign-in card instead. Nothing here needs a session.
const POLL_MS = 10000;
const CAPTION_MS = 10000;
const $ = (s) => document.querySelector(s);
const fmt = (n) => (Number(n) || 0).toLocaleString("en-US");
const SEV_WORD = { critical: "critical", high: "high", medium: "medium", low: "low", info: "info" };

let stage = null, stagePromise = null, timer = 0, life = null, last = null;
let captionAt = 0, captionTimer = 0, filter = null;

function ago(ts) {
  const s = Math.max(0, Math.round((Date.now() - Date.parse(ts)) / 1000));
  if (!Number.isFinite(s)) return "";
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  return `${Math.round(s / 3600)} h ago`;
}
const ruleName = (id) => String(id || "").replace(/_/g, " ");

async function fetchPulse(signal) {
  const res = await fetch("/api/public/pulse", { credentials: "same-origin", signal, headers: { Accept: "application/json" } });
  if (res.status === 404) return null;
  if (!res.ok) throw Error(`pulse ${res.status}`);
  return res.json();
}

function setKpi(id, value) {
  const node = $(id);
  node.classList.remove("skel");
  node.textContent = fmt(value);
}

function renderPulse(pulse) {
  setKpi("#lk-open", pulse.kpis.open);
  setKpi("#lk-critical", pulse.kpis.critical);
  setKpi("#lk-incidents", pulse.kpis.incidents);
  setKpi("#lk-events", pulse.kpis.events);
  const quiet = !pulse.arcs.length && !pulse.kpis.open;
  $("#landing").classList.toggle("landing-quiet", quiet);
  $("#landing-live").dataset.mode = quiet ? "off" : "live";
  $("#landing-kicker-text").textContent = quiet
    ? `LIVE · quiet: the attack replays every ${pulse.replay_minutes || 10} min`
    : "LIVE · attack replaying now";
  caption();
}

// One sentence under the headline's claim: what the stage is pointing at, or the newest alert.
function captionText() {
  const sel = stage?.selection();
  const pulse = last;
  if (!pulse) return "";
  if (sel?.arc) {
    const a = sel.arc;
    return `${a.city} → ${pulse.hq.name}${a.incident != null ? ` · Incident ${a.incident}` : ""} · ${fmt(a.count)} events · ${SEV_WORD[a.severity] || a.severity}`;
  }
  if (sel?.incident != null) return `Incident ${sel.incident}`;
  const l = pulse.latest;
  if (!l) return `Watching ${pulse.hq.name}`;
  return `${ruleName(l.rule)}${l.city ? ` · ${l.city} → ${pulse.hq.name}` : ""}${l.incident != null ? ` · Incident ${l.incident}` : ""} · ${ago(l.ts)}`;
}
// aria-live, so it changes at most once per CAPTION_MS unless the visitor picked something.
function caption(now = false) {
  const node = $("#stage-caption");
  const text = captionText();
  const write = () => {
    captionAt = Date.now();
    const span = node.firstChild || node.appendChild(document.createElement("span"));
    if (span.textContent !== text) span.textContent = text;
  };
  clearTimeout(captionTimer);
  const wait = CAPTION_MS - (Date.now() - captionAt);
  if (now || wait <= 0 || !node.firstChild) write();
  else captionTimer = setTimeout(write, wait);
}

function pressKpi(name) {
  filter = name;
  for (const b of document.querySelectorAll("#landing-kpis button")) b.setAttribute("aria-pressed", String(b.dataset.kpi === name));
}

async function ensureStage() {
  if (stage) return stage;
  stagePromise ||= import("./hero-stage.js").then(({ createStage }) => {
    if (!life || life.signal.aborted) return null;
    stage = createStage($("#stage"), { onSelect: () => caption(true) });
    return stage;
  });
  return stagePromise;
}

async function tick() {
  clearTimeout(timer);
  if (!life) return;
  try {
    const pulse = await fetchPulse(life.signal);
    if (!life || !pulse) return;
    last = pulse;
    renderPulse(pulse);
    (await ensureStage())?.data(pulse);
    $("#stage").hidden = false;
    $("#landing-kpis").hidden = false;
  } catch (error) {
    if (error.name === "AbortError") return;
    if (!last) { $("#stage").hidden = true; $("#landing-kpis").hidden = true; }
  }
  if (life && !document.hidden) timer = setTimeout(tick, POLL_MS);
}

async function enter(hash, button) {
  const error = $("#landing-error");
  error.textContent = "";
  button.disabled = true;
  try {
    const res = await fetch("/api/auth/demo", { method: "POST", credentials: "same-origin",
      headers: { Accept: "application/json", "Content-Type": "application/json" }, body: "{}" });
    const data = await res.json().catch(() => ({}));
    if (res.status === 404) return window.WatchpostSignIn?.();
    if (!res.ok) throw Error(data.error || (res.status === 429 ? "Busy right now. Try again in a minute." : `Error ${res.status}`));
    window.WatchpostEnter(data, hash);
  } catch (e) {
    error.textContent = e.message;
  } finally {
    button.disabled = false;
  }
}

function wire(signal) {
  const on = (node, type, fn) => node.addEventListener(type, fn, { signal });
  on($("#landing-enter"), "click", (e) => enter("dashboard", e.currentTarget));
  for (const card of document.querySelectorAll("#landing [data-deeplink]")) on(card, "click", (e) => enter(card.dataset.deeplink, e.currentTarget));
  for (const b of document.querySelectorAll("#landing-kpis button")) {
    on(b, "click", async () => {
      const s = await ensureStage();
      const kind = b.dataset.kpi;
      if (kind === "critical") {
        const off = filter === "critical";
        pressKpi(off ? null : "critical");
        s?.focus({ severity: off ? null : "critical" });
      } else if (kind === "incidents") {
        pressKpi("incidents");
        s?.focus({ severity: null });
        s?.cycleIncident();
      } else {
        pressKpi(null);
        s?.focus({ severity: null, incident: null });
      }
      caption(true);
    });
  }
  on(document, "visibilitychange", () => { if (!document.hidden && life) tick(); else clearTimeout(timer); });
}

// Resolves true when the landing is showing, false when this server has no public demo.
// Sign-out paths can ask twice in a row (a 401 and its catch); both get the same answer.
let starting = null;
export function start() {
  starting ||= begin().finally(() => { starting = null; });
  return starting;
}
async function begin() {
  if (life) return true;
  let pulse;
  try { pulse = await fetchPulse(); }
  catch { pulse = undefined; }  // network or server trouble: still show the landing without live numbers
  if (pulse === null) return false;
  life = new AbortController();
  document.body.classList.add("landing-on");
  $("#landing").hidden = false;
  wire(life.signal);
  if (pulse) {
    last = pulse;
    renderPulse(pulse);
    ensureStage().then((s) => { if (s && last) s.data(last); });
    timer = setTimeout(tick, POLL_MS);
  } else {
    $("#stage").hidden = true;
    $("#landing-kpis").hidden = true;
    timer = setTimeout(tick, POLL_MS);
  }
  return true;
}

export function stop() {
  clearTimeout(timer);
  clearTimeout(captionTimer);
  life?.abort();
  life = null;
  stage?.dispose();
  stage = null;
  stagePromise = null;
  last = null;
  filter = null;
  pressKpi(null);
  document.body.classList.remove("landing-on");
  $("#landing").hidden = true;
  $("#stage-caption").replaceChildren();
}
