// Headless UI check: every view at 320px, 390px and 1440px, plus keyboard triage.
// Needs playwright-core and a Chromium (headless shell) outside this repo; no node deps are added here.
//
//   NODE_PATH=/path/to/node_modules CHROME=/path/to/chrome-headless-shell node scripts/ui_check.js
//
// It starts its own server on SIEM_PORT (default 8090) with a throwaway database under /tmp, loads the
// synthetic demo data as admin, runs the checks, and stops that server by PID. Exit code 1 on any failure.
// What it asserts per view: no horizontal page scroll, every visible input/select/textarea/button and
// link has an accessible name (a small in-page audit, not axe), landmarks and aria-current are present,
// tap targets are at least 44px tall on phones, and no JS errors. It is not a screen-reader audit.
// A second server on SIEM_PORT+1 runs with SIEM_PUBLIC_DEMO=1 to cover the signed-out landing, the demo
// entry, Back between the landing, the sign-in card and the console, and the phone tab bar's clearance.
"use strict";
const { chromium } = require("playwright-core");
const { spawn, execFileSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const PORT = process.env.SIEM_PORT || "8090";
const BASE = `http://127.0.0.1:${PORT}/`;
const ADMIN_PW = "ui-check-admin-pass-1";
const ANALYST_PW = "ui-check-analyst-pass-1";
const VIEWER_PW = "ui-check-viewer-pass-1";
const failures = [];
const fail = (msg) => { failures.push(msg); console.log(`  FAIL ${msg}`); };
const ok = (msg) => console.log(`  ok   ${msg}`);
const check = (cond, msg) => (cond ? ok(msg) : fail(msg));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function startServer(port = PORT, extra = {}) {
  const dir = fs.mkdtempSync(path.join("/tmp", "watchpost-ui-"));
  const env = { ...process.env, ...extra, SIEM_PORT: String(port), SIEM_HOST: "127.0.0.1", SIEM_DB: path.join(dir, "ui.db"),
    SIEM_ADMIN_PASSWORD: ADMIN_PW, SIEM_ANALYST_PASSWORD: ANALYST_PW, SIEM_VIEWER_PASSWORD: VIEWER_PW,
    SIEM_RATE_LIMIT: "0" };
  const proc = spawn("python3", ["main.py"], { cwd: path.join(__dirname, ".."), env, stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (d) => { stderr += d; });
  return { proc, dir, stderr: () => stderr };
}

async function waitReady(base = BASE) {
  for (let i = 0; i < 100; i += 1) {
    try { const r = await fetch(`${base}api/health`); if (r.status === 200 || r.status === 503) return; } catch { /* not up yet */ }
    await sleep(100);
  }
  throw new Error("server did not start");
}

// In-page audit. Accessible name: aria-labelledby, aria-label, a wrapping or for= label, title, or text.
function audit(minTap) {
  const visible = (n) => {
    const r = n.getBoundingClientRect();
    const st = getComputedStyle(n);
    return r.width > 0 && r.height > 0 && st.visibility !== "hidden" && n.checkVisibility() && !n.closest("[hidden]") && !n.closest("svg");
  };
  const name = (n) => {
    const by = n.getAttribute("aria-labelledby");
    if (by) return by.split(/\s+/).map((id) => document.getElementById(id)?.textContent || "").join(" ").trim();
    if (n.getAttribute("aria-label")) return n.getAttribute("aria-label").trim();
    if (["INPUT", "SELECT", "TEXTAREA"].includes(n.tagName)) {
      const lab = n.closest("label") || (n.id && document.querySelector(`label[for="${n.id}"]`));
      if (lab) return lab.textContent.trim() || (n.type === "checkbox" ? "(checkbox label)" : "");
      return (n.getAttribute("title") || "").trim();
    }
    return (n.textContent || "").trim() || (n.getAttribute("title") || "").trim();
  };
  const problems = [];
  const scope = document.querySelector("dialog[open]") || document;
  for (const n of scope.querySelectorAll("input:not([type=hidden]), select, textarea, button, a[href], summary")) {
    if (!visible(n)) continue;
    const desc = `${n.tagName.toLowerCase()}${n.name ? `[name=${n.name}]` : ""}${n.className ? `.${String(n.className).split(" ")[0]}` : ""}`;
    if (!name(n)) problems.push(`unlabeled ${desc}`);
    // Inline text links are exempt from the target size (WCAG 2.5.8); link-styled buttons are not.
    if (minTap && (n.tagName !== "A" || n.matches(".button, .ph a, .bmore, .page-head a"))) {
      const target = ["checkbox", "radio"].includes(n.type) ? n.closest("label") || n : n;
      const h = target.getBoundingClientRect().height;
      if (h < minTap - 0.5) problems.push(`small tap target ${desc} "${name(n).slice(0, 30)}" ${Math.round(h)}px`);
    }
  }
  const sw = document.scrollingElement.scrollWidth, vw = window.innerWidth;
  if (sw > vw) {
    // Name the widest offenders to make a failure actionable.
    const wide = [...document.querySelectorAll("body *")].filter((n) => n.getBoundingClientRect().right > vw + 1 && !n.closest(".table-wrap, .cov-scroll, svg") && visible(n))
      .slice(0, 4).map((n) => `${n.tagName.toLowerCase()}.${String(n.className).split(" ")[0]}`);
    problems.push(`horizontal scroll ${sw}px > ${vw}px (${wide.join(", ")})`);
  }
  if (document.querySelectorAll("main").length !== 1) problems.push("expected exactly one <main>");
  const nav = document.querySelector("nav");
  if (!nav || !nav.getAttribute("aria-label")) problems.push("nav without aria-label");
  return problems;
}

async function login(browser, user, pw, width, extra = {}) {
  const ctx = await browser.newContext({
    viewport: { width, height: extra.height || (width === 320 ? 568 : width === 390 ? 844 : 900) },
    hasTouch: extra.hasTouch ?? width < 761, isMobile: !!extra.isMobile, reducedMotion: extra.reducedMotion,
  });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("console", (m) => {
    // 4xx answers the UI handles itself (409 on demo reload, 404 optional routes) are not JS errors.
    if (m.type() === "error" && !/status of 4\d\d/.test(m.text())) errors.push(`console: ${m.text()}`);
  });
  await page.goto(BASE);
  await page.fill("input[name=username]", user);
  await page.fill("input[name=password]", pw);
  await page.click("#login-form button[type=submit]");
  await page.waitForSelector("body.authed");
  return { ctx, page, errors };
}

async function show(page, hash) {
  await page.evaluate((h) => { location.hash = h; }, hash);
  await page.waitForFunction(() => document.querySelector("#view").childElementCount > 0);
  await page.waitForTimeout(700);
}

async function auditView(page, label, width) {
  const problems = await page.evaluate(audit, width <= 400 ? 44 : 0);
  check(!problems.length, `${width}px ${label}${problems.length ? `: ${problems.join("; ")}` : ""}`);
}

// Send a finger tap without changing the desktop context's primary pointer media queries.
async function tapWithSecondaryTouch(session, locator) {
  await locator.scrollIntoViewIfNeeded();
  const box = await locator.boundingBox();
  await session.send("Input.dispatchTouchEvent", { type: "touchStart",
    touchPoints: [{ x: box.x + box.width / 2, y: box.y + box.height / 2 }] });
  await session.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
}

async function checkGraphIncident(page, width, incidentId, secondaryTouch) {
  const hosts = ["us-east-1", "us-west-2", "eu-west-1"].map((region) => `payments-api-${region}.platform.example.com`);
  const label = `Initial Access → Credential Access → Lateral Movement: ${hosts.join(", ")}`;
  await page.route("**/api/graph", (route) => route.fulfill({ json: {
    nodes: [{ id: 0, type: "incident", ref: incidentId, severity: "critical", label }], edges: [],
  } }), { times: 1 });
  await show(page, "graph");
  const phone = width < 761;
  if (phone) await page.locator(".graph-key summary").click();
  await page.getByRole("searchbox", { name: "Find a node" }).fill(hosts[0]);
  const result = page.locator(".graph-results button");
  if (secondaryTouch) {
    check(await page.evaluate(() => matchMedia("(hover: hover) and (pointer: fine)").matches),
      `${width}px touch laptop has a fine primary pointer`);
    await tapWithSecondaryTouch(secondaryTouch, result);
  } else await result.click();
  await page.waitForFunction(() => document.querySelector(".graph-tip")?.style.top);
  if (secondaryTouch) {
    await tapWithSecondaryTouch(secondaryTouch, page.getByRole("button", { name: "Investigate", exact: true }));
  } else if (phone) {
    const button = page.getByRole("button", { name: "Investigate", exact: true });
    const fits = await button.evaluate((el) => {
      const b = el.getBoundingClientRect(), stage = el.closest(".graph-stage").getBoundingClientRect();
      return b.height >= 44 && b.top >= stage.top && b.bottom <= stage.bottom
        && b.left >= stage.left && b.right <= stage.right;
    });
    check(fits, `${width}px wrapped graph title leaves the full Investigate button in the stage`);
    if (!fits) return;
    await button.tap();
  } else {
    check(await page.getByRole("button", { name: "Investigate", exact: true }).count() === 0,
      `${width}px selected graph has no Investigate button`);
    await page.locator(".graph-canvas").press("Enter");
  }
  await page.getByRole("heading", { level: 1, name: new RegExp(`^Incident #${incidentId}:`) }).waitFor();
  ok(`${width}px selected graph incident opens its details`);
}

// These fixtures contain at most one incident, one high alert and one host.
function paintedGraphMarks({ nodes, links }) {
  const canvas = document.querySelector("canvas.graph-canvas");
  const counts = [...document.querySelectorAll(".graph-counts b")].map(b => Number(b.textContent));
  if (!canvas || counts[0] !== nodes || counts[1] !== links) return null;
  const { width, height } = canvas;
  const pixels = canvas.getContext("2d").getImageData(0, 0, width, height).data;
  const colors = new Map([[0xbb99ff, "incident"], [0xffac61, "alert"], [0x5ce3ee, "host"]]);
  const marks = {};
  for (let y = 0; y < height; y += 2) for (let x = 0; x < width; x += 2) {
    const i = 4 * (y * width + x);
    if (pixels[i + 3] !== 255) continue;
    const type = colors.get((pixels[i] << 16) | (pixels[i + 1] << 8) | pixels[i + 2]);
    if (type && !marks[type]) marks[type] = { x: x * canvas.clientWidth / width, y: y * canvas.clientHeight / height };
  }
  return Object.keys(marks).length === nodes ? marks : null;
}

async function checkRestoredGraph(ctx, width) {
  const page = await ctx.newPage();
  try {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.route(/\/api\/graph(?:\?before=42)?$/, route => {
      const older = route.request().url().endsWith("before=42");
      const nodes = [{ id: 0, type: "incident", ref: older ? 1 : 2, severity: "high", label: "Case" },
        { id: 1, type: "alert", severity: "high", techniques: [], label: "Alert" }];
      const edges = [{ type: "membership", source: 1, target: 0 }];
      if (!older) {
        nodes.push({ id: 2, type: "host", label: "Host" });
        edges.push({ type: "evidence", source: 1, target: 2 });
      }
      return route.fulfill({ json: { nodes, edges, limited: !older, next_before: older ? null : 42 } });
    });
    const alerts = page.locator('.graph-type[data-type="alert"]');
    async function expectPaint(nodes, links, label) {
      const canvas = page.locator(".graph-canvas");
      await canvas.scrollIntoViewIfNeeded();
      await page.waitForFunction(paintedGraphMarks, { nodes, links }, { timeout: 5000 });
      ok(`${width}px ${label} paints the ${nodes} visible node symbols`);
    }
    async function toggleAlerts() {
      if (!await alerts.isVisible()) await page.locator(".graph-key summary").click();
      await alerts.click();
    }
    await page.goto(BASE + "#graph");
    await expectPaint(3, 2, "latest graph");
    await toggleAlerts();
    await expectPaint(2, 0, "isolated host and incident");
    await show(page, "alerts");
    await page.locator("#alert-filter-form").waitFor({ state: "attached" });
    await show(page, "graph");
    await expectPaint(2, 0, "restored filter");
    await page.getByRole("link", { name: "Older alerts" }).click();
    await page.getByRole("link", { name: "Latest alerts" }).waitFor();
    await expectPaint(1, 0, "older filtered graph");
    await toggleAlerts();
    await expectPaint(2, 1, "older graph with Alerts re-enabled");
    await page.getByRole("link", { name: "Latest alerts" }).click();
    await page.getByRole("link", { name: "Older alerts" }).waitFor();
    await expectPaint(3, 2, "latest graph with Alerts re-enabled");
  } finally { await page.close(); }
}

// A coarse pointer wider than a phone still has to open details from the selected node.
async function checkGraphTouch(browser, width, height, incidentId, gesture = "tap") {
  const { ctx, page, errors } = await login(browser, "admin", ADMIN_PW, width, {
    height, hasTouch: true, isMobile: true, reducedMotion: "reduce",
  });
  try {
    await page.route("**/api/graph", (route) => route.fulfill({ json: {
      nodes: [{ id: 0, type: "incident", ref: incidentId, severity: "critical", label: "Touch target" }], edges: [],
    } }));
    await show(page, "graph");
    const media = await page.evaluate(() => ({
      coarse: matchMedia("(hover: none), (pointer: coarse)").matches,
      narrow: matchMedia("(max-width: 760px)").matches,
    }));
    check(media.coarse, `${width}px touch media ${JSON.stringify(media)}`);
    check(!media.narrow, `${width}px touch check stays outside the phone layout`);
    const painted = await page.waitForFunction(paintedGraphMarks, { nodes: 1, links: 0 });
    const { incident: point } = await painted.jsonValue();
    const box = await page.locator("canvas.graph-canvas").boundingBox();
    const x = box.x + point.x, y = box.y + point.y;
    if (gesture === "hold") {
      const session = await ctx.newCDPSession(page);
      await session.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y }] });
      await page.getByRole("button", { name: "Investigate", exact: true }).waitFor();
      await session.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
      check(await page.locator(".graph-tip").isVisible(), `${width}px held node stays selected after release`);
    } else await page.touchscreen.tap(x, y);
    await page.waitForFunction(() => document.querySelector(".graph-tip")?.style.top);
    const button = page.getByRole("button", { name: "Investigate", exact: true });
    const fit = await button.evaluate((el) => {
      const b = el.getBoundingClientRect(), stage = el.closest(".graph-stage").getBoundingClientRect();
      const node = el.closest(".graph-stage").querySelector("canvas").getBoundingClientRect();
      const cx = node.left + node.width / 2, cy = node.top + node.height / 2;
      return {
        w: b.width, h: b.height, tab: el.tabIndex,
        inside: b.top >= stage.top && b.bottom <= stage.bottom && b.left >= stage.left && b.right <= stage.right,
        covers: b.left <= cx && b.right >= cx && b.top <= cy && b.bottom >= cy,
      };
    });
    check(fit.w >= 44 && fit.h >= 44 && fit.tab >= 0 && fit.inside && !fit.covers,
      `${width}px touch Investigate is ${Math.round(fit.w)}x${Math.round(fit.h)}, in stage, off the node`);
    await page.locator("canvas.graph-canvas").focus();
    await page.keyboard.press("Tab");
    check(await page.evaluate(() => document.activeElement?.textContent) === "Investigate",
      `${width}px Investigate is the next tab stop`);
    await button.tap();
    await page.getByRole("heading", { level: 1, name: new RegExp(`^Incident #${incidentId}:`) }).waitFor();
    check(!errors.length, `${width}px touch graph has no JS errors${errors.length ? `: ${errors.join(" | ")}` : ""}`);
    ok(`${width}px touch opens the selected incident`);
  } finally {
    await ctx.close();
  }
}

// SVG font-size is in user units. Include the screen transform to catch a
// readable CSS declaration being scaled down by the chart's viewBox.
function matrixGeometry(box) {
  const labels = [...box.querySelectorAll(".heat text")];
  const columns = [...box.querySelectorAll(".tactic")];
  const bounds = box.getBoundingClientRect();
  const edges = columns.map((column) => {
    const ctm = column.getScreenCTM();
    return { left: ctm.e, right: ctm.e + column.width.baseVal.value * ctm.a };
  });
  const impact = columns.findIndex((column) => column.querySelector(".th title").textContent === "Impact");
  return {
    columns: columns.length,
    font: Math.min(...labels.map((el) => {
      const m = el.getScreenCTM();
      return parseFloat(getComputedStyle(el).fontSize) * Math.hypot(m.c, m.d);
    })),
    fit: edges.every(({ left, right }) => left >= bounds.left - 0.02 && right <= bounds.right + 0.02),
    clipped: labels.filter((el) => {
      const { left, right } = el.getBoundingClientRect();
      const column = el.ownerSVGElement;
      const m = column.getScreenCTM();
      return left < m.e - 0.02 || right > m.e + column.width.baseVal.value * m.a + 0.02;
    }).map((el) => el.firstChild.textContent),
    impactRight: edges[impact]?.right, containerRight: bounds.right,
    contentWidth: box.scrollWidth, containerWidth: box.clientWidth, pageWidth: document.scrollingElement.scrollWidth,
  };
}

async function main() {
  const server = startServer(PORT, { SIEM_PUBLIC_DEMO: "0" });
  console.log(`server pid ${server.proc.pid}, db ${server.dir}`);
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  try {
    await waitReady();
    const overview = await (await fetch(BASE + "overview")).text();
    check(overview.includes("Open the console") && !/running an attack right now|every value is synthetic|all data is synthetic/i.test(overview),
      "private overview describes an empty installation accurately");

    // Login form (logged out), phones first.
    for (const width of [320, 390, 1440]) {
      const ctx = await browser.newContext({ viewport: { width, height: width === 320 ? 568 : width === 390 ? 844 : 900 } });
      const p = await ctx.newPage();
      let releaseLoader;
      const loaderGate = new Promise((resolve) => { releaseLoader = resolve; });
      await p.route("**/load-console.js", async (route) => { await loaderGate; await route.continue(); });
      await p.goto(BASE, { waitUntil: "commit" });
      const submit = p.locator("#login-form button[type=submit]");
      check(await submit.isDisabled(), `${width}px sign-in is disabled before the loader runs`);
      releaseLoader();
      await p.waitForLoadState("load");
      await p.waitForSelector("#login-view:not([hidden])");
      check(await submit.isEnabled(), `${width}px sign-in is enabled after the submit guard loads`);
      await auditView(p, "login form", width);
      check(await p.locator("#login-view").getByText("All data is synthetic.").isVisible(),
        `${width}px sign-in includes the data disclosure`);
      await ctx.close();
    }

    const privateViewer = await login(browser, "viewer", VIEWER_PW, 390);
    try {
      const { page } = privateViewer;
      await page.reload();
      await page.locator("body.authed #tab-more").click();
      let entries = 0;
      page.on("request", r => { if (r.method() === "POST" && r.url().endsWith("/api/auth/demo")) entries++; });
      const availability = page.waitForResponse(r => r.request().method() === "GET" && r.url().endsWith("/api/auth/demo"));
      await page.locator("#logout").click();
      await page.locator("#login-form").waitFor();
      check((await (await availability).json()).available === false && await page.locator("#landing-back").isHidden()
        && new URL(page.url()).hash === "#signin" && entries === 0,
        "private password sign-out after reload shows only password entry and creates no demo session");
    } finally { await privateViewer.ctx.close(); }

    // Demo data, loaded through the Admin view like a person would.
    const admin = await login(browser, "admin", ADMIN_PW, 1440);
    await show(admin.page, "admin");
    await admin.page.click("text=Load demo data");
    await admin.page.waitForSelector("text=Alerts created", { timeout: 60000 });
    ok("demo data loaded");
    // A fresh document must keep the flat map out of view until the globe is ready.
    const firstLoad = await admin.ctx.newPage();
    let releaseOrbit;
    const orbitGate = new Promise((resolve) => { releaseOrbit = resolve; });
    await firstLoad.route("**/orbit.js", async (route) => { await orbitGate; await route.continue(); });
    const orbitRequested = firstLoad.waitForRequest("**/orbit.js");
    await firstLoad.goto(BASE, { waitUntil: "domcontentloaded" });
    await firstLoad.getByRole("button", { name: "Map details" }).click();
    await orbitRequested;
    const flatMap = firstLoad.locator("#map svg.worldmap");
    await flatMap.waitFor({ state: "attached" });
    check(!await flatMap.isVisible(), "flat map stays hidden while the globe module is pending");
    releaseOrbit();
    await firstLoad.locator("canvas.orbit-surface").waitFor({ state: "visible" });
    await firstLoad.close();
    await admin.page.goto(BASE + "#dashboard");
    for (const width of [1101, 1180, 1280, 1440, 1920]) {
      await admin.page.setViewportSize({ width, height: 900 });
      await admin.page.reload();
      await admin.page.waitForSelector("#attack-chart .cellg");
      const size = await admin.page.locator("#attack-chart").evaluate(matrixGeometry);
      check(size.columns === 15 && size.fit && size.impactRight <= size.containerRight + 0.02
        && size.contentWidth === size.containerWidth && size.pageWidth === width && !size.clipped.length && size.font >= 11,
        `${width}px ATT&CK matrix: ${size.font.toFixed(2)}px labels, IMPACT right ${size.impactRight?.toFixed(2)} / ${size.containerRight.toFixed(2)}, clipped [${size.clipped}]`);
    }
    await admin.page.setViewportSize({ width: 1440, height: 900 });

    const alertId = await admin.page.evaluate(async () => (await (await fetch("/api/alerts?status=open&severity=critical,high")).json())[0].id);
    // Age a real alert in the throwaway database so both pending SLA targets are overdue.
    execFileSync("python3", ["-c", [
      "import sqlite3, sys",
      "with sqlite3.connect(sys.argv[1]) as db:",
      "    db.execute(\"UPDATE alerts SET event_count = 12345, created_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-7 days') WHERE id = ?\", (sys.argv[2],))",
    ].join("\n"), path.join(server.dir, "ui.db"), String(alertId)]);
    await show(admin.page, "alerts");
    const tabletRow = admin.page.locator(`.alert-results tr[data-id="${alertId}"]`);
    for (const width of [768, 1024]) {
      await admin.page.setViewportSize({ width, height: 1024 });
      check(await tabletRow.evaluate(/** @param {HTMLTableRowElement} row */ (row) => {
        const queue = row.closest(".alert-results");
        const header = queue?.querySelector("th:nth-child(5)");
        const count = row.cells[4];
        if (!queue || header?.textContent !== "Events" || count.textContent !== "12345"
          || !row.querySelector('.sla-badge[title*="ack and resolve"]')) return false;
        const fitsOnOneLine = [header, count].every((cell) => {
          const text = document.createRange();
          text.selectNodeContents(cell);
          const [line, next] = text.getClientRects();
          const box = cell.getBoundingClientRect();
          return line?.width > 0 && !next && line.left >= box.left && line.right <= box.right;
        });
        return fitsOnOneLine && queue.scrollWidth === queue.clientWidth && document.documentElement.scrollWidth === innerWidth;
      }), `${width}px overdue alert keeps the Events heading and 12345 count on one line each and the queue fits`);
    }
    await admin.page.setViewportSize({ width: 1440, height: 900 });
    const incidentId = await admin.page.evaluate(async () => (await (await fetch("/api/incidents")).json())[0]?.id);
    await checkGraphTouch(browser, 820, 1180, incidentId);
    await checkGraphTouch(browser, 820, 1180, incidentId, "hold");
    await checkGraphTouch(browser, 1024, 1366, incidentId);
    const ruleId = await admin.page.evaluate(async () => (await (await fetch("/api/rules")).json())[0].id);
    // A saved search, so the hunt page shows "Promote to detection…" (state.csrf is the app's own token).
    const savedStatus = await admin.page.evaluate(async () => (await fetch("/api/hunt/saved", { method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf },
      body: JSON.stringify({ name: "UI check failed logins", query: "event_type:auth_failure" }) })).status);
    check(savedStatus === 201, `saved a search for the promote dialog (${savedStatus})`);
    // Exercise logout, expired MFA and sign-in again in the same tab.
    const page = admin.page;
    check(await page.locator("#login-view[hidden]").count() === 1, "signed-in page keeps the sign-in section hidden");
    await page.click("#logout");
    const expired = "sign-in step expired; sign in again";
    await page.route("**/api/auth/login", (route) => route.fulfill({
      json: { mfa_required: true, mfa_token: "ui-test-challenge" },
    }), { times: 1 });
    await page.route("**/api/auth/mfa", (route) => route.fulfill({ status: 401, json: { error: expired } }), { times: 1 });
    await page.fill("#login-form [name=username]", "admin");
    await page.fill("#login-form [name=password]", ADMIN_PW);
    await page.click("#login-form button[type=submit]");
    await page.fill("#mfa-code", "000000");
    await page.click("#mfa-form button[type=submit]");
    await page.waitForSelector("#login-error:visible");
    check(await page.textContent("#login-error") === expired && await page.isVisible("#login-form")
      && await page.locator("#mfa-form").count() === 0, "expired MFA after logout restores the password form and shows the server message in #login-error");
    await page.fill("#login-form [name=username]", "admin");
    await page.fill("#login-form [name=password]", ADMIN_PW);
    await page.click("#login-form button[type=submit]");
    await page.waitForSelector("body.authed");
    check(await page.locator("#login-view[hidden]").count() === 1 && !admin.errors.length, "sign-in succeeds after the expired challenge");
    await admin.ctx.close();

    const views = ["dashboard", "graph", "incidents", "alerts", `alerts/${alertId}`, incidentId ? `incidents/${incidentId}` : null, "events",
      "hunt", "hunt/user%3Aalice%20last%3A7d", "overview", "ingest", "rules", "noise", "coverage", "health", "admin", "account",
      "entity/user/alice"].filter(Boolean);

    for (const width of [320, 390, 1440]) {
      console.log(`\n== ${width}px, admin ==`);
      const { ctx, page, errors } = await login(browser, "admin", ADMIN_PW, width);
      if (width <= 400) {
        check(await page.isHidden("#nav"), `${width}px nav folded behind the tab bar's More button`);
        await page.click("#tab-more");
        check(await page.isVisible("#nav") && (await page.getAttribute("#tab-more", "aria-expanded")) === "true", "More opens the nav sheet (aria-expanded=true)");
        check(await page.isHidden("#nav button[data-view=alerts]"), "the sheet leaves out the tab bar's views");
        await page.click("#nav button[data-view=events]");
        await page.waitForTimeout(500);
        check(await page.isHidden("#nav") && page.url().endsWith("#events"), "choosing a view closes the sheet");
      }
      await checkGraphIncident(page, width, incidentId);
      if (width === 390 || width === 1440) await checkRestoredGraph(ctx, width);
      if (width === 1440) await checkGraphIncident(page, width, incidentId, await ctx.newCDPSession(page));
      for (const v of views) {
        await show(page, v);
        await auditView(page, `#${v}`, width);
        check(await page.locator("#strip .synthetic, #view .synthetic, #view .syn").count() === 0,
          `${width}px #${v} has no repeated origin badges`);
        if (v === "alerts") {
          const toggle = page.locator(".alert-filter-toggle");
          const form = page.locator("#alert-filter-form");
          const row = page.locator(".alert-results tr.clickable").first();
          const rule = row.locator("td").nth(2);
          if (width <= 760) {
            check(await toggle.isVisible() && !await form.isVisible() && await toggle.getAttribute("aria-expanded") === "false",
              `${width}px queue filters start collapsed`);
            check(!await rule.isVisible() && await page.evaluate(() => {
              const wrap = document.querySelector(".alert-results");
              const badge = wrap?.querySelector("td .pill")?.getBoundingClientRect();
              const bounds = wrap?.querySelector(".alert-title")?.getBoundingClientRect();
              return wrap && badge && bounds && bounds.left >= badge.right && bounds.top < badge.bottom && wrap.scrollWidth === wrap.clientWidth;
            }), `${width}px the badge sits beside the title and the queue fits without scrolling sideways`);
            const overdueRow = page.locator(`.alert-results tr[data-id="${alertId}"]`);
            check(await overdueRow.evaluate(/** @param {HTMLTableRowElement} tr */ (tr) => {
              const badge = tr.querySelector('span[title*="ack and resolve"]');
              const title = tr.querySelector(".alert-title")?.getBoundingClientRect();
              const queue = tr.closest(".table-wrap");
              if (!(badge instanceof HTMLElement) || !badge.checkVisibility() || !badge.innerText.includes("overdue")
                || !title || !queue) return false;
              const bounds = tr.getBoundingClientRect(), flag = badge.getBoundingClientRect();
              const status = tr.querySelector(".st-open")?.getBoundingClientRect(), count = tr.cells[4].getBoundingClientRect();
              const time = tr.querySelector("time b")?.getBoundingClientRect(), date = tr.querySelector("time small")?.getBoundingClientRect();
              if (!status || !time || !date) return false;
              const metadata = [status, count, time, date];
              return flag.width > 0 && flag.height > 0 && flag.left >= bounds.left && flag.right <= bounds.right
                && flag.left >= title.right && flag.top < title.bottom && flag.bottom > title.top
                && metadata.every((r) => r.width > 0 && r.height > 0 && r.top >= title.bottom && r.bottom <= bounds.bottom)
                && Math.max(...metadata.map((r) => r.top)) < Math.min(...metadata.map((r) => r.bottom))
                && status.right <= count.left && count.right <= time.left && time.right <= date.left
                && date.right <= bounds.right && queue.scrollWidth === queue.clientWidth;
            }), `${width}px overdue alert keeps status, event count and full timestamp on the second line with a visible overdue badge and no queue overflow`);
            const title = await row.locator(".alert-title").textContent();
            const ruleId = await rule.textContent();
            await row.click();
            await page.getByRole("heading", { name: title, exact: true }).waitFor();
            check((await page.locator(".card p").filter({ hasText: /^Rule:/ }).innerText()).includes(ruleId),
              `${width}px detail shows the queue's full title and rule ID`);
            await page.keyboard.press("Escape");
            await toggle.click();
            check(await form.isVisible() && await toggle.getAttribute("aria-expanded") === "true", `${width}px one tap opens filters`);
            await form.locator("[name=severity]").selectOption("high");
            await form.locator("[type=submit]").click();
            await toggle.filter({ hasText: "Showing open high" }).waitFor();
            await toggle.click();
            await form.locator("#alert-filter-reset").click();
            await toggle.filter({ hasText: "Showing all alerts" }).waitFor();
            check(!await form.isVisible(), `${width}px apply and reset update the collapsed filter summary`);
          } else {
            check(!await toggle.isVisible() && await form.isVisible() && await rule.isVisible(),
              `${width}px desktop retains its filter form and rule column`);
          }
          const related = page.locator(".active-incidents");
          await related.locator("summary").click();
          check(await related.locator("tbody tr[data-id]").first().isVisible(), `${width}px active incidents expand`);
          await related.locator("summary").click();
        }
        if (v === "events") {
          const message = await page.locator(".event-log tr[data-id] td:last-child").first().innerText();
          check(message.length > 0 && !message.includes("[SYNTHETIC"), `${width}px event rows show the message without its fixture marker`);
        }
        if (width >= 390 && v === "dashboard") {
          await page.waitForSelector("#attack-chart .cellg");
          const size = await page.locator("#attack-chart").evaluate((box) => {
            box.scrollLeft = box.scrollWidth;
            const result = { offset: box.scrollLeft, total: box.scrollWidth, visible: box.clientWidth,
              page: document.scrollingElement.scrollWidth, overflow: getComputedStyle(box).overflowX };
            box.scrollLeft = 0;
            return result;
          });
          if (width === 390) {
            check(["auto", "scroll"].includes(size.overflow) && size.offset > 0
              && size.offset === size.total - size.visible && size.page === width,
              `390px ATT&CK matrix scrolls ${size.offset}px inside its ${size.visible}px box (${size.total}px content, ${size.page}px page)`);
          } else {
            check(size.offset === 0 && size.total === size.visible, `${width}px ATT&CK matrix fits its ${size.visible}px box`);
          }
        }
      }
      await show(page, "overview");
      const triage = await page.evaluate(() => { const c = document.querySelector("#triage-metrics");
        return { rows: c ? c.querySelectorAll("tbody tr").length : 0, synth: !!c?.querySelector(".pill.synthetic") }; });
      check(triage.rows > 0 && !triage.synth, `${width}px overview renders triage metrics without a repeating origin badge (${triage.rows} rows)`);
      await show(page, "health");
      const sources = await page.evaluate(() => { const c = document.querySelector("#source-health");
        return { rows: c ? c.querySelectorAll("tbody tr").length : 0, pills: c ? c.querySelectorAll(".pill").length : 0 }; });
      check(sources.rows > 0 && sources.pills > 0, `${width}px health renders the log source health panel (${sources.rows} rows)`);
      await show(page, `hunt/${encodeURIComponent("event_type:auth_failure | top src_ip")}`);
      const top = await page.evaluate(() => { const t = document.querySelector("#hunt-agg table");
        return { cols: t ? [...t.querySelectorAll("th")].map((h) => h.textContent).join(",") : "", links: t ? t.querySelectorAll("tbody a").length : 0 }; });
      check(top.cols === "src_ip,count,percent" && top.links > 0, `${width}px hunt "| top src_ip" renders a table with pivot links (${top.links})`);
      await auditView(page, "hunt top", width);
      await show(page, `hunt/${encodeURIComponent("event_type:auth_failure | timechart span=1h")}`);
      const chart = page.locator("#hunt-agg");
      check(await chart.locator("svg[role=img]").isVisible(), `${width}px populated timechart paints its chart`);
      await chart.getByText("Data table", { exact: true }).click();
      check(await chart.locator("tbody tr").first().isVisible(), `${width}px timechart data rows are readable`);
      const current = await page.evaluate(() => [...document.querySelectorAll("#nav [aria-current=page]")].map((b) => b.dataset.view));
      check(current.length <= 1, `aria-current marks at most one nav item (${current.join(",") || "none on the entity page"})`);
      await show(page, "rules");
      check((await page.evaluate(() => document.querySelector("#nav [aria-current=page]")?.dataset.view)) === "rules", "aria-current=page on the Rules nav item");

      // Dialogs: each one fits the screen, is labelled, and passes the audit.
      const dialogs = [
        ["resolve dialog", `alerts/${alertId}`, "button:has-text('Resolve…')"],
        ["event dialog", "events", "#view tr.clickable"],
        ["propose-change dialog", "rules", `#rule-${ruleId} button:has-text('Propose change…')`],
        ["rule-suppression dialog", "rules", `#rule-${ruleId} button:has-text('Schedule suppression…')`],
        ["rules import dialog", "rules", "button:has-text('Import rules…')"],
        ["sigma import dialog", "rules", "button:has-text('Import Sigma rule…')"],
        ["promote dialog", "hunt", "button:has-text('Promote to detection…')"],
        ["asset dialog", "admin", "button:has-text('Add asset')"],
        ["shortcut help", "alerts", "#kbd-help"],
      ];
      for (const [label, view, trigger] of dialogs) {
        await show(page, view);
        if (width <= 400 && trigger === "#kbd-help") {
          await page.tap("#tab-more");
          await page.tap(trigger);
          check(await page.locator("#modal h2").textContent() === "Keyboard shortcuts", `${width}px tap opens shortcut help`);
        } else await page.locator(trigger).first().click();
        await page.waitForSelector("#modal[open]");
        const box = await page.evaluate(() => { const r = document.querySelector("#modal").getBoundingClientRect(); return { l: r.left, r: r.right, w: innerWidth, label: document.querySelector("#modal").getAttribute("aria-labelledby") }; });
        check(box.l >= 0 && box.r <= box.w, `${width}px ${label} fits the screen (${Math.round(box.l)}..${Math.round(box.r)} of ${box.w})`);
        check(!!box.label, `${width}px ${label} is labelled by its heading`);
        await auditView(page, label, width);
        await page.keyboard.press("Escape");
        check(await page.isHidden("#modal"), `${width}px Esc closes the ${label}`);
      }

      // Backtest: preview a draft in the propose dialog, submit it, then find the same block in the review evidence.
      await show(page, "rules");
      await page.locator("#rule-brute_force_ip button:has-text('Propose change…')").click();
      await page.waitForSelector("#modal[open]");
      await page.fill("#modal textarea[name=params]", JSON.stringify({ threshold: 1000 }));
      await page.click("#backtest-run");
      await page.waitForFunction(() => /Backtest done/.test(document.querySelector("#backtest-status")?.textContent || ""), null, { timeout: 30000 });
      const preview = await page.evaluate(() => ({ text: document.querySelector("#backtest-preview")?.textContent || "",
        live: document.querySelector("#backtest-status")?.getAttribute("role") }));
      check(preview.text.includes("Backtest on stored events") && /Lost [1-9]/.test(preview.text) && preview.text.includes("Warning: loses"),
        `${width}px backtest preview shows lost findings and the open-alert warning`);
      check(preview.live === "status", `${width}px backtest result is announced in a status live region`);
      await page.locator("#backtest-preview summary").first().click();
      const fits = await page.evaluate(() => { const r = document.querySelector("#modal").getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth; });
      check(fits, `${width}px propose dialog with the backtest still fits the screen`);
      await auditView(page, "backtest preview", width);
      await page.fill("#modal textarea[name=reason]", `ui check backtest at ${width}px`);
      await page.click("#modal button[type=submit]");
      await page.waitForSelector("#modal", { state: "hidden" });
      await show(page, "rules");
      const block = page.locator("#view .backtest").first();
      check(await block.count() === 1 && (await block.textContent()).includes("Warning: loses"), `${width}px review evidence shows the backtest block`);
      await block.locator("summary").first().click();
      check(await block.locator("details[open] a[href^='#entity/']").count() > 0, `${width}px expanded backtest list links to entity pages`);
      await auditView(page, "rules with an expanded backtest", width);
      check(!errors.length, `${width}px no JS errors${errors.length ? `: ${errors.join(" | ")}` : ""}`);
      await ctx.close();
    }

    // Motion follows the document scroll and preserves layout, navigation and fallbacks.
    console.log("\n== scroll motion and reload ==");
    {
      const { ctx, page } = await login(browser, "admin", ADMIN_PW, 320);
      await show(page, "dashboard");
      await page.waitForTimeout(1000);
      check(await page.locator("#p-health").evaluate((n) => getComputedStyle(n).opacity === "0"), "below-fold panel waits for scrolling");
      const motion = await page.locator("#p-health").evaluate(async (node) => {
        const before = { top: node.offsetTop, height: node.offsetHeight };
        let shifts = 0;
        const observer = new PerformanceObserver((list) => { for (const entry of list.getEntries()) if (!entry.hadRecentInput) shifts += entry.value; });
        observer.observe({ type: "layout-shift" });
        node.scrollIntoView({ block: "center" });
        const samples = [];
        const start = performance.now();
        await new Promise((resolve) => {
          const frame = () => { samples.push(Number(getComputedStyle(node).opacity));
            if (performance.now() - start < 1100) requestAnimationFrame(frame); else resolve(); };
          requestAnimationFrame(frame);
        });
        observer.disconnect();
        return { animated: samples.some((v) => v > 0 && v < 1), opacity: Number(getComputedStyle(node).opacity),
          stable: node.offsetTop === before.top && node.offsetHeight === before.height, shifts };
      });
      check(motion.animated && motion.opacity === 1,
        `scrolling reveals the panel and leaves it readable (intermediate frame ${motion.animated}, final opacity ${motion.opacity})`);
      check(motion.stable && motion.shifts === 0, `reveal preserves layout (CLS ${motion.shifts})`);
      await page.evaluate(() => { history.replaceState(null, "", location.pathname); scrollTo(0, 600); });
      await page.reload();
      await page.waitForSelector("#soc");
      await page.waitForTimeout(1000);
      check(await page.evaluate(() => scrollY === 0 && history.scrollRestoration === "manual"), "reload returns to the document top");
      await page.evaluate(() => { location.hash = "main"; });
      await page.waitForTimeout(100);
      check(await page.evaluate(() => scrollY > 0 && document.body.dataset.view === "dashboard"), "in-page hash jumps without replacing the view");
      await page.reload();
      await page.waitForSelector("#soc");
      await page.waitForTimeout(1000);
      check(await page.evaluate(() => Math.abs(document.querySelector("#main").getBoundingClientRect().top) < 1), "reload preserves the hash destination");
      await page.emulateMedia({ reducedMotion: "reduce" });
      check(await page.locator(".reveal-pending").evaluateAll((nodes) => nodes.every((n) => getComputedStyle(n).opacity === "1" && getComputedStyle(n).transform === "none")), "enabling reduced motion makes pending content visible immediately");
      await show(page, "overview");
      check(await page.locator(".reveal-pending").count() === 0
        && await page.locator("#view h1").evaluate((n) => getComputedStyle(n).animationName === "none"), "reduced motion disables reveals and intros on new views");
      await ctx.close();
      const noScript = await browser.newContext({ javaScriptEnabled: false, viewport: { width: 320, height: 568 } });
      const plain = await noScript.newPage();
      await plain.goto(BASE);
      check(await plain.locator("#login-form").isVisible()
        && await plain.locator(".credit").last().isVisible(), "sign-in content and footer remain visible without JavaScript");
      await noScript.close();
    }

    // Keyboard triage as admin.
    console.log("\n== keyboard triage (admin) ==");
    {
      const { ctx, page, errors } = await login(browser, "admin", ADMIN_PW, 1440);
      await show(page, "alerts");
      const rows = await page.$$eval("[data-kbd-list] tr.clickable", (r) => r.map((x) => x.dataset.id));
      check(rows.length >= 2, `alerts list has ${rows.length} rows`);
      const sel = () => page.evaluate(() => ({ id: document.activeElement?.dataset?.id, cls: document.activeElement?.classList.contains("kbd-selected"),
        ring: getComputedStyle(document.activeElement).outlineStyle }));
      await page.keyboard.press("j");
      let s = await sel();
      check(s.id === rows[0] && s.cls && s.ring !== "none", `j selects the first alert with a visible focus ring (${s.ring})`);
      await page.keyboard.press("j");
      check((await sel()).id === rows[1], "j moves to the second alert");
      await page.keyboard.press("k");
      check((await sel()).id === rows[0], "k moves back");
      await page.keyboard.press("j");
      await page.keyboard.press("Enter");
      await page.waitForFunction((id) => location.hash === `#alerts/${id}`, rows[1]);
      await page.waitForTimeout(500);
      ok("Enter opens the selected alert");
      await page.fill("textarea[name=body]", "");
      await page.focus("textarea[name=body]");
      await page.keyboard.type("jkr/?");
      check((await page.evaluate(() => location.hash)) === `#alerts/${rows[1]}` && await page.isHidden("#modal")
        && (await page.inputValue("textarea[name=body]")) === "jkr/?", "keys typed in the note box stay text, no shortcut fires");
      await page.fill("textarea[name=body]", "");
      await page.evaluate(() => document.activeElement.blur());
      const statusBefore = await page.evaluate(() => document.querySelector("#view .card .row .pill:nth-child(2)").textContent);
      if (statusBefore === "open") {
        await page.keyboard.press("a");
        await page.waitForFunction(() => document.querySelector("#view .card .row .pill:nth-child(2)")?.textContent === "investigating");
        ok("a starts investigating");
      }
      await page.keyboard.press("r");
      await page.waitForSelector("#modal[open]");
      check((await page.textContent("#modal h2")) === "Resolve alert", "r opens the resolve dialog");
      await page.keyboard.press("j");
      check((await page.evaluate(() => location.hash)) === `#alerts/${rows[1]}`, "j does nothing while the dialog is open");
      await page.keyboard.press("Escape");
      check(await page.isHidden("#modal"), "Esc closes the dialog first");
      check((await page.evaluate(() => location.hash)) === `#alerts/${rows[1]}`, "and stays on the alert");
      await page.keyboard.press("Escape");
      await page.waitForFunction(() => location.hash === "#alerts");
      await page.waitForTimeout(600);
      check((await sel()).id === rows[1], "Esc returns to the list with the alert still selected");
      await page.keyboard.press("/");
      await page.waitForFunction(() => location.hash.startsWith("#hunt"));
      await page.waitForTimeout(600);
      check(await page.evaluate(() => document.activeElement?.name === "q"), "/ opens Hunt and focuses the query box");
      await page.evaluate(() => document.activeElement.blur());
      await page.keyboard.press("?");
      check((await page.textContent("#modal h2")) === "Keyboard shortcuts", "? shows the shortcut help");
      await page.keyboard.press("Escape");
      await show(page, "incidents");
      // Leave Hunt before its query returns, then reopen it without the shortcut.
      let releaseQuery;
      const held = new Promise((resolve) => { releaseQuery = resolve; });
      await page.route("**/api/hunt?*", async (route) => { await held; await route.continue(); }, { times: 1 });
      const started = page.waitForRequest("**/api/hunt?*");
      await page.keyboard.press("/");
      await started;
      await page.click('#nav [data-view="incidents"]');
      await page.waitForSelector('[data-kbd-list="incidents"]');
      releaseQuery();
      await page.click('#nav [data-view="hunt"]');
      await page.waitForSelector("#view [data-search]");
      check(await page.locator('#nav [data-view="hunt"]').evaluate((b) => b === document.activeElement),
        "leaving a pending Hunt cancels shortcut focus on the next visit");
      await show(page, "incidents");
      await page.keyboard.press("j");
      const inc = await page.evaluate(() => document.activeElement?.getAttribute("href"));
      check(/^#(incidents|alerts)\/\d+$/.test(inc || ""), `j selects the first incident card (${inc})`);
      await page.keyboard.press("Enter");
      await page.waitForFunction((h) => location.hash === h, inc);
      await page.waitForTimeout(500);
      await page.keyboard.press("Escape");
      await page.waitForFunction(() => location.hash === "#incidents");
      await page.waitForTimeout(500);
      check((await page.evaluate(() => document.activeElement?.getAttribute("href"))) === inc, "Esc returns to Incidents with the card selected");
      check(!errors.length, `no JS errors during triage${errors.length ? `: ${errors.join(" | ")}` : ""}`);
      await ctx.close();
    }

    // Phone More owns the keyboard until dismissed, even on a writable detail page.
    {
      const { ctx, page } = await login(browser, "analyst", ANALYST_PW, 390);
      for (const view of ["alerts", "incidents"]) {
        const records = await (await ctx.request.get(BASE + "api/" + view)).json();
        const { id } = records.find(record => record.status === "open");
        const detail = `${view}/${id}`;
        const apiUrl = BASE + "api/" + detail;
        const storedStatus = async () => (await (await ctx.request.get(apiUrl)).json()).status;
        await show(page, detail);
        await page.getByRole("button", { name: "Start investigating", exact: true }).waitFor();
        const more = page.locator("#tab-more");
        await more.tap();
        await page.keyboard.press("a");
        check(await more.getAttribute("aria-expanded") === "true" && await storedStatus() === "open",
          `More keeps ${detail} open when the analyst presses a`);
        await page.keyboard.press("Escape");
        check(await more.getAttribute("aria-expanded") === "false" && new URL(page.url()).hash === "#" + detail
          && await more.evaluate(b => b === document.activeElement), `Escape closes More on ${detail} and refocuses More`);
        const [update] = await Promise.all([
          page.waitForResponse(r => r.url() === apiUrl + "/status" && r.request().method() === "POST"),
          page.keyboard.press("a"),
        ]);
        check(update.ok() && await storedStatus() === "investigating", `a updates stored ${detail} after More closes`);
      }
      await ctx.close();
    }

    // Viewer: can move and open, has no action keys.
    console.log("\n== keyboard triage (viewer) ==");
    {
      const { ctx, page, errors } = await login(browser, "viewer", VIEWER_PW, 390);
      await show(page, "alerts");
      await page.keyboard.press("j");
      const id = await page.evaluate(() => document.activeElement?.dataset?.id);
      await page.keyboard.press("Enter");
      await page.waitForFunction((x) => location.hash === `#alerts/${x}`, id);
      await page.waitForTimeout(500);
      ok("viewer: j + Enter opens an alert");
      await page.keyboard.press("r");
      await page.keyboard.press("a");
      await page.waitForTimeout(400);
      check(await page.isHidden("#modal"), "viewer: r opens no resolve dialog");
      check((await page.evaluate(() => [...document.querySelectorAll("#view button")].map((b) => b.textContent))).every((t) => !/Resolve|investigating/.test(t)), "viewer: no action buttons");
      await page.keyboard.press("Escape");
      await page.waitForFunction(() => location.hash === "#alerts");
      ok("viewer: Esc returns to the list");
      await page.keyboard.press("?");
      check(!/(^|\n)r\b/.test(await page.textContent("#modal")) && !(await page.textContent("#modal")).includes("resolve dialog"), "viewer: help lists no action keys");
      await page.keyboard.press("Escape");
      for (const v of ["dashboard", "graph", "alerts", "hunt", "coverage", "rules"]) { await show(page, v); await auditView(page, `viewer #${v}`, 390); }
      check(await page.locator("a[href='/api/rules/export']").count() === 1 && await page.locator("button:has-text('Import rules…')").count() === 0
        && await page.locator("button:has-text('Import Sigma rule…')").count() === 0,
        "viewer: rules export link shown, no import buttons");
      await show(page, "hunt");
      check(await page.locator("button:has-text('Promote to detection…')").count() === 0, "viewer: no promote button on saved searches");
      check(await page.locator("#masked-pill").count() === 0, "viewer: no Masked view pill while viewer_masking is off (the default)");
      await page.goto(BASE + "#account");
      await page.reload();
      await page.getByRole("heading", { name: "Your sessions" }).waitFor();
      check(await page.getByRole("heading", { name: "Two-factor sign-in" }).isVisible(),
        "password viewer retains account security on direct entry");
      check(!errors.length, `viewer: no JS errors${errors.length ? `: ${errors.join(" | ")}` : ""}`);
      await ctx.close();
    }
    // The public fixture owns a second database. Retire the private server first.
    const stopped = new Promise(resolve => server.proc.once("exit", resolve));
    server.proc.kill("SIGTERM");
    await stopped;
    await checkPublicDemo(browser);
  } finally {
    await browser.close();
    server.proc.kill("SIGTERM");  // our own server only, by PID
    fs.rmSync(server.dir, { recursive: true, force: true });
  }
  console.log(`\n${failures.length ? `UI CHECK FAILED (${failures.length})` : "UI CHECK OK"}`);
  process.exit(failures.length ? 1 : 0);
}

// Exercise the actual saved-view controls against a mix of critical and medium routes.
async function checkSavedMap(browser, base, width, height) {
  const ctx = await browser.newContext({ viewport: { width, height }, reducedMotion: "reduce", hasTouch: width === 390 });
  try {
    // Start without WebGL so the flat fallback's labels and taps are checked, then reload with WebGL for the globe.
    await ctx.addInitScript(() => {
      if (localStorage.getItem("ui-check-webgl")) return;
      const real = HTMLCanvasElement.prototype.getContext;
      HTMLCanvasElement.prototype.getContext = function (type, ...rest) { return /webgl/.test(type) ? null : real.call(this, type, ...rest); };
    });
    await ctx.request.post(base + "api/auth/login", { data: { username: "admin", password: ADMIN_PW } });
    const snapshot = await (await ctx.request.get(base + "api/dashboard/investigation")).json();
    const critical = snapshot.arcs.filter(a => a.severity === "critical");
    check(critical.length === 2 && snapshot.arcs.length === 6, `${width}px fixture has two critical and four other routes`);
    const page = await ctx.newPage();
    await page.goto(base + "#dashboard");
    const stage = page.locator(".investigation-stage");
    const status = page.locator(".combined-tools [role=status]");
    const incident = page.locator(".combined-tools a[href^='#incidents/']");
    async function expectRoutes(arcs, step) {
      const names = arcs.map(a => a.city).sort();
      await page.waitForFunction(n => document.querySelector(".combined-tools [role=status]")?.textContent.startsWith(n + " routes ·"), arcs.length);
      // The flat fallback draws SVG marks; the globe draws on a canvas, so read the routes handed to it.
      const [drawn, paths] = await page.evaluate(() => {
        const node = document.querySelector(".combined-view .investigation-stage");
        if (node.dataset.render === "flat") {
          return [[...node.querySelectorAll(".stage-flat .mk")].map(m => m.dataset.city).sort(), node.querySelectorAll("g.arcs path").length];
        }
        const shown = investigationForView(Dash.mapView.pulse, Dash.mapView.severities).arcs;
        return [shown.map(a => a.city).sort(), shown.length];
      });
      check(JSON.stringify(drawn) === JSON.stringify(names) && paths === arcs.length,
        `${width}px ${step} shows ${names.join(", ")} and counts ${arcs.length} routes`);
    }
    const picker = page.getByRole("combobox", { name: "Saved dashboard view" });
    const apply = async value => {
      await picker.selectOption(value);
      await page.getByRole("button", { name: "Apply", exact: true }).click();
    };
    await page.locator('.investigation-stage[data-render="flat"] .stage-flat svg').waitFor();
    await expectRoutes(snapshot.arcs, "Default");
    const labels = page.locator('.investigation-stage[data-render="flat"] .stage-flat .mk text');
    const clipped = await labels.evaluateAll(nodes => nodes.filter(n => {
      const r = n.getBoundingClientRect(), svg = n.ownerSVGElement.getBoundingClientRect();
      const box = n.closest(".investigation-stage").getBoundingClientRect();
      return r.left < Math.max(svg.left, box.left) - 1 || r.right > Math.min(svg.right, box.right) + 1 ||
        r.top < Math.max(svg.top, box.top) - 1 || r.bottom > Math.min(svg.bottom, box.bottom) + 1;
    }).map(n => n.textContent));
    check(await labels.count() === snapshot.arcs.length && !clipped.length, `${width}px flat city labels fit the drawing area (${clipped.join(", ") || "all fit"})`);
    await stage.scrollIntoViewIfNeeded();
    const boxes = await labels.evaluateAll(nodes => nodes.map(n => n.getBoundingClientRect().toJSON()));
    const overlap = boxes.some((a, i) => boxes.slice(i + 1).some(b =>
      a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom));
    check(!overlap, `${width}px flat city labels are separated`);
    if (process.env.UI_SCREENSHOTS) await stage.screenshot({ path: path.join(process.env.UI_SCREENSHOTS, `flat-${width}.png`) });
    for (const arc of snapshot.arcs) {
      const label = stage.locator(".stage-flat").getByText(arc.city, { exact: true });
      const box = await label.boundingBox();
      const x = box.x + box.width / 2, y = box.y + box.height / 2;
      if (width === 390) await page.touchscreen.tap(x, y);
      else await page.mouse.click(x, y);
      const linkMatches = arc.incident == null ? await incident.isHidden() :
        await incident.isVisible() && await incident.getAttribute("href") === `#incidents/${arc.incident}`;
      check(await status.textContent() === arc.city && linkMatches,
        `${width}px pressing ${arc.city} selects its city and incident (${arc.incident ?? "none"})`);
    }
    const medium = snapshot.arcs.find(a => a.severity === "medium" && a.incident != null);
    await stage.locator(`.mk[data-city="${medium.city}"] circle.core`).click();
    check(await incident.getAttribute("href") === `#incidents/${medium.incident}`, `${width}px selected medium city opens its incident`);
    await page.getByText("Save a view", { exact: true }).click();
    await page.locator(".view-save-form [name=name]").fill(`Critical only ${width}`);
    await page.locator(".view-save-form [name=filter]").selectOption("critical");
    await page.getByRole("button", { name: "Save new" }).click();
    await expectRoutes(critical, "saved view");
    const saved = await picker.inputValue();
    check(await incident.isHidden(), `${width}px saving clears the excluded city and incident link`);
    await page.evaluate(() => localStorage.setItem("ui-check-webgl", "1"));
    await page.reload();
    await page.locator('.investigation-stage[data-render="globe"] canvas.orbit-surface').waitFor();
    await apply("");
    await expectRoutes(snapshot.arcs, "globe Default");
    const frozen = await stage.locator(".orbit-beams").evaluate(async canvas => {
      const bearing = canvas.parentElement.querySelector(".orbit-bearing");
      const start = bearing.textContent, routes = canvas.toDataURL();
      await new Promise(resolve => setTimeout(resolve, 300));
      return bearing.textContent === start && routes === canvas.toDataURL();
    });
    check(frozen, `${width}px reduced motion holds the camera and route beams still`);
    await apply(saved);
    await expectRoutes(critical, "applied globe view");
    await Promise.all([page.waitForResponse("**/api/dashboard/investigation"), page.evaluate(() => Live.refreshSummary())]);
    await page.waitForFunction(() => !Dash.mapView.fetching);
    await expectRoutes(critical, "refreshed globe view");
    if (process.env.UI_SCREENSHOTS) await page.locator("#p-map").screenshot({ path: path.join(process.env.UI_SCREENSHOTS, `critical-globe-${width}.png`) });
    const ids = new Set(critical.map(a => a.incident).filter(id => id != null));
    const seen = new Set();
    for (const _ of ids) {
      await page.getByRole("button", { name: "Next incident" }).click();
      const city = await status.textContent();
      const arc = critical.find(a => a.city === city);
      const href = await incident.getAttribute("href");
      if (arc && href === `#incidents/${arc.incident}`) seen.add(arc.incident);
    }
    check(ids.size > 0 && seen.size === ids.size, `${width}px filtered globe cycles only through incidents linked to visible routes`);
    await page.getByRole("button", { name: "Map details" }).click();
    await page.getByRole("button", { name: "2D", exact: true }).click();
    const details = await page.locator("#map .mk").evaluateAll(rows => rows.map(row => row.dataset.city).sort());
    check(JSON.stringify(details) === JSON.stringify(critical.map(a => a.city).sort()), `${width}px Map details agrees with the saved view`);
    await page.getByRole("button", { name: "Combined view" }).click();
    await expectRoutes(critical, "reopened combined view");
    await apply("");
    await expectRoutes(snapshot.arcs, "restored Default");
  } finally { await ctx.close(); }
}

// A globe load that stops making progress falls back to the flat map after 10 s, while a slow load that keeps
// finishing steps (each under 10 s, more than 10 s in total) still ends on the globe. Neither paints the flat
// map before the globe.
async function checkGlobeStall(browser, base, width, height) {
  for (const stalled of [true, false]) {
    const ctx = await browser.newContext({ viewport: { width, height } });
    try {
      await ctx.addInitScript(() => {
        new MutationObserver(() => {
          const stage = document.querySelector(".combined-view .investigation-stage");
          if (stage?.querySelector(".stage-flat svg") && stage.dataset.render !== "flat") window.flatBeforeGlobe = true;
          if (stage?.dataset.render === "flat" && !window.flatAt) window.flatAt = performance.now();
        }).observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ["data-render"] });
      });
      const held = [];
      if (stalled) {
        // The first earth images never answer: no error, no bytes.
        await ctx.route("**/textures/earth-*-1024.webp", route => { held.push(route); });
      } else {
        const late = ms => async route => { await sleep(ms); await route.continue().catch(() => {}); };
        await ctx.route("**/orbit.js", late(7000));
        await ctx.route("**/textures/earth-*-1024.webp", late(7000));
      }
      const page = await ctx.newPage();
      await page.goto(base);
      await page.waitForSelector("body.authed");
      const stage = page.locator(".combined-view .investigation-stage");
      if (stalled) {
        await page.waitForFunction(() => document.querySelector(".combined-view .investigation-stage")?.dataset.render === "loading");
        const started = Date.now();
        await stage.locator(".stage-flat svg").waitFor({ timeout: 20000 });
        const waited = Date.now() - started;
        check(await stage.getAttribute("data-render") === "flat" && await stage.getAttribute("data-failed") === "true" &&
          waited >= 8000 && !(await page.evaluate(() => window.flatBeforeGlobe)),
          `${width}px a stalled globe load falls back to the flat map after ${Math.round(waited / 100) / 10} s`);
      } else {
        const started = Date.now();
        await page.waitForFunction(() => document.querySelector(".combined-view .investigation-stage")?.dataset.render === "globe",
          null, { timeout: 40000 });
        const waited = Date.now() - started;
        check(waited > 10000 && !(await page.evaluate(() => window.flatAt || window.flatBeforeGlobe)),
          `${width}px a slow globe load that keeps progressing ends on the globe after ${Math.round(waited / 100) / 10} s, never flat`);
      }
    } finally {
      await ctx.close();
    }
  }
}

// The signed-out front door (SIEM_PUBLIC_DEMO=1): a visitor lands straight in the read-only console, the
// Watchpost wordmark opens the overview page, and sign out reaches the operator card.
// The flat map never shows before the globe: a two-core device goes straight to the globe, and only a
// device without WebGL draws the flat map. The dashboard offers no graph view of its own.
async function checkLowPowerMap(browser, base, width, height) {
  for (const webgl of [true, false]) {
    const ctx = await browser.newContext({ viewport: { width, height } });
    try {
      await ctx.addInitScript(webgl => {
        Object.defineProperty(Navigator.prototype, "hardwareConcurrency", { get: () => 2 });
        if (!webgl) {
          const real = HTMLCanvasElement.prototype.getContext;
          HTMLCanvasElement.prototype.getContext = function (type, ...rest) { return /webgl/.test(type) ? null : real.call(this, type, ...rest); };
        }
        // Record whether the flat map ever had a drawing while the stage was not in its no-WebGL fallback.
        new MutationObserver(() => {
          const stage = document.querySelector(".combined-view .investigation-stage");
          if (stage?.querySelector(".stage-flat svg") && stage.dataset.render !== "flat") window.flatBeforeGlobe = true;
        }).observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ["data-render"] });
      }, webgl);
      const page = await ctx.newPage();
      await page.goto(base);
      await page.waitForSelector("body.authed");
      const stage = page.locator(".combined-view .investigation-stage");
      if (webgl) {
        await stage.locator('canvas.orbit-surface').waitFor();
        await page.waitForFunction(() => document.querySelector(".combined-view .investigation-stage")?.dataset.render === "globe");
        check(!(await stage.locator(".stage-flat svg").count()) && !(await page.evaluate(() => window.flatBeforeGlobe)),
          `${width}px low-power dashboard shows the globe and never the flat map`);
      } else {
        await stage.locator(".stage-flat svg").waitFor();
        check(await stage.getAttribute("data-render") === "flat" && await stage.locator(".stage-flat svg").isVisible() &&
          !(await page.evaluate(() => window.flatBeforeGlobe)), `${width}px dashboard without WebGL falls back to the flat map`);
      }
      check(await stage.locator(".stage-switch, [data-stage-mode], .stage-halo").count() === 0,
        `${width}px ${webgl ? "low-power" : "no-WebGL"} dashboard has no Map/Graph switch`);
    } finally { await ctx.close(); }
  }
}

async function checkPublicDemo(browser) {
  const port = Number(PORT) + 1;
  const base = `http://127.0.0.1:${port}/`;
  const demo = startServer(port, { SIEM_PUBLIC_DEMO: "1" });
  try {
    await waitReady(base);
    const seed = await browser.newContext();
    try {
      const login = await seed.request.post(base + "api/auth/login", { data: { username: "admin", password: ADMIN_PW } });
      const loaded = await seed.request.post(base + "api/demo/load", {
        headers: { "X-CSRF-Token": (await login.json()).csrf_token }, data: {},
      });
      if (!loaded.ok()) throw Error(`Demo fixture failed (${loaded.status()})`);
    } finally { await seed.close(); }
    execFileSync("python3", ["-c", [
      "import sqlite3, sys",
      "with sqlite3.connect(sys.argv[1]) as db:",
      "    db.execute(\"UPDATE alerts SET severity='medium'\")",
      "    db.execute(\"UPDATE events SET severity=CASE WHEN src_ip LIKE '192.0.2.%' THEN 'critical' ELSE 'medium' END\")",
    ].join("\n"), path.join(demo.dir, "ui.db")]);
    for (const [width, height] of [[390, 844], [1280, 900], [2560, 1440]]) await checkSavedMap(browser, base, width, height);
    for (const [width, height] of [[320, 568], [1440, 900]]) await checkLowPowerMap(browser, base, width, height);
    await checkGlobeStall(browser, base, 390, 844);
    for (const width of [320, 390, 1280, 1440, 2560]) {
      console.log(`\n== ${width}px, public demo landing ==`);
      const height = width === 320 ? 568 : width === 390 ? 844 : width === 2560 ? 1440 : 900;
      const ctx = await browser.newContext({ viewport: { width, height }, hasTouch: width < 761, deviceScaleFactor: width === 390 ? 3 : 1 });
      const page = await ctx.newPage();
      const errors = [];
      let demoPosts = 0;
      page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
      page.on("request", (r) => { if (r.method() === "POST" && r.url().endsWith("/api/auth/demo")) demoPosts += 1; });
      await page.goto(base);
      await page.waitForSelector("body.authed");
      await page.waitForTimeout(800);
      await auditView(page, "console", width);
      check(page.url().endsWith("#dashboard") && (await page.textContent("#who-name")).includes("read-only"),
        `${width}px a signed-out visit lands straight inside the read-only console`);
      check(demoPosts === 1, `${width}px one password-free demo session is opened (${demoPosts})`);

      const combined = page.locator(".combined-view");
      await combined.locator('.investigation-stage[data-render="globe"] canvas.orbit-surface').waitFor();
      async function checkResolution(canvases, name) {
        const sharp = await canvases.evaluateAll(nodes => nodes.length > 0 && nodes.every(canvas => {
          const scale = Math.min(devicePixelRatio, 2);
          return canvas.width === Math.round(canvas.clientWidth * scale) &&
            canvas.height === Math.round(canvas.clientHeight * scale);
        }));
        check(sharp, `${width}px ${name} uses the capped device resolution`);
      }
      await checkResolution(combined.locator(".stage-globe canvas"), "globe and routes");
      // One graph: the dashboard shows the globe alone, and the Graph page is the only graph.
      check(await combined.locator(".stage-switch, [data-stage-mode], .stage-halo").count() === 0,
        `${width}px the dashboard map has no Globe/Graph switch and no graph layer`);
      const globeShown = await page.waitForFunction(() => {
        const node = document.querySelector(".combined-view .stage-globe");
        return node && getComputedStyle(node).visibility === "visible" && Number(getComputedStyle(node).opacity) > .9;
      }, null, { timeout: 5000 }).then(() => true, () => false);
      check(globeShown, `${width}px the dashboard map shows the globe`);
      await page.locator("#p-map").getByRole("button", { name: "Map details" }).click();
      await page.locator("#p-map").getByRole("button", { name: "Combined view" }).click();
      await combined.locator('.investigation-stage[data-render="globe"]').waitFor();
      check(await combined.getByRole("link", { name: "Open full graph" }).isVisible(),
        `${width}px the populated dashboard globe links to the full graph`);
      if (process.env.UI_SCREENSHOTS) {
        await page.screenshot({ path: path.join(process.env.UI_SCREENSHOTS, `dashboard-${width}.png`) });
      }
      const expectedSurface = { 390: [372, 332], 1280: [598, 456], 2560: [1327, 646] }[width];
      if (expectedSurface) {
        const surface = await combined.locator(".investigation-stage").boundingBox();
        const canvas = await combined.locator(".stage-globe").boundingBox();
        // Allow font and scrollbar differences while catching collapsed or viewport-sized maps.
        check(surface && canvas && Math.abs(surface.width - expectedSurface[0]) <= expectedSurface[0] * .1
          && Math.abs(surface.height - expectedSurface[1]) <= expectedSurface[1] * .1
          && Math.abs(surface.width - canvas.width) < 2 && Math.abs(surface.height - canvas.height) < 2,
          `${width}px map canvas fills its ${Math.round(surface.width)} × ${Math.round(surface.height)} surface`);
        await show(page, "alerts");
        await page.locator(".active-incidents summary").click();
        const chips = page.locator(".active-incidents .pill.stage");
        await chips.first().waitFor();
        const sizes = await chips.evaluateAll(nodes => nodes.map(node => node.getBoundingClientRect().height));
        check(sizes.every(size => size >= 20 && size <= 22),
          `${width}px all ${sizes.length} populated kill-chain badges retain their 21px line height`);
        await show(page, "dashboard");
      }
      const snapshot = await (await page.request.get(base + "api/dashboard/investigation")).json();
      const incidents = snapshot.graph.nodes.filter(node => node.type === "incident");
      const nextIncident = combined.getByRole("button", { name: "Next incident" });
      const incidentLink = combined.getByRole("link", { name: /Incident #/ });
      let linked = false;
      for (const _ of incidents) {
        await nextIncident.click();
        const city = await combined.getByRole("status").textContent();
        const href = await incidentLink.getAttribute("href");
        linked = snapshot.arcs.some(arc => arc.city === city && href === `#incidents/${arc.incident}`);
        if (linked) break;
      }
      check(linked, `${width}px selected city links to its incident in the investigation graph`);
      const footerRows = await combined.evaluate(view => {
        const top = sel => Math.round(view.querySelector(sel).getBoundingClientRect().top);
        return top(".combined-tools a[href^='#graph']") === top(".combined-tools > button:not([hidden])")
          && view.querySelector(".combined-tools").getBoundingClientRect().height <= 110;  // two 44px rows, not three
      });
      check(width > 760 || footerRows, `${width}px the map footer keeps Next incident and Open full graph on one row with the incident link shown`);
      const incidentHash = await incidentLink.getAttribute("href");
      await incidentLink.click();
      await page.waitForURL(url => url.hash === incidentHash);
      await page.locator("#view tr.clickable").first().click();
      const backToIncident = page.locator("#view p > a").filter({ hasText: /^← Incident #/ });
      await backToIncident.waitFor();
      check(await backToIncident.getAttribute("href") === incidentHash, `${width}px alert links back to the selected incident`);
      await backToIncident.click();
      await page.waitForURL(url => url.hash === incidentHash);
      await page.getByRole("link", { name: "← Dashboard", exact: true }).click();
      check(new URL(page.url()).hash === "#dashboard", `${width}px the second Back link returns to Dashboard`);
      // The map's graph link carries the selected incident, and the Graph page opens focused on it.
      await nextIncident.click();
      const chosen = (await incidentLink.getAttribute("href")).split("/")[1];
      const fullGraph = combined.getByRole("link", { name: "Open full graph" });
      check(await fullGraph.getAttribute("href") === `#graph/incident/${chosen}`,
        `${width}px Open full graph carries the selected incident #${chosen}`);
      await fullGraph.click();
      await page.locator("canvas.graph-canvas").waitFor();
      await checkResolution(page.locator("canvas.graph-canvas"), "graph");
      await page.waitForFunction(n => {
        const tip = document.querySelector(".graph-tip");
        return tip && !tip.hidden && tip.textContent.includes(`Incident #${n}`);
      }, chosen, { timeout: 5000 }).then(() => true, () => false).then(ok =>
        check(ok, `${width}px the Graph page opens with incident #${chosen} selected`));
      // Labels appear once the graph has bloomed in; the boxes are rounded, so allow one pixel.
      await page.waitForFunction(() => JSON.parse(document.querySelector("canvas.graph-canvas")?.dataset.labels || "[]").length,
        null, { timeout: 10000 }).catch(() => {});
      const labelsApart = await page.evaluate(() => {
        const boxes = JSON.parse(document.querySelector("canvas.graph-canvas")?.dataset.labels || "[]")
          .map(([x, y, w]) => ({ x: x - w / 2 + .5, y: y - 12 + .5, w: w - 1, h: 15 }));
        const hit = (a, b) => a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
        return boxes.length > 0 && boxes.every((a, i) => boxes.every((b, j) => j <= i || !hit(a, b)));
      });
      check(labelsApart, `${width}px Graph page labels never overlap each other`);
      if (process.env.UI_SCREENSHOTS) {
        await page.screenshot({ path: path.join(process.env.UI_SCREENSHOTS, `graph-page-${width}.png`) });
      }
      await page.goto("about:blank");
      await page.goto(base + "#account");
      await page.waitForURL("**/#dashboard");
      check(demoPosts === 1, `${width}px existing demo session returns from Account without a new session`);
      if (width === 2560) {
        for (const resized of [768, 1920, 3440, 3840]) {
          await page.setViewportSize({ width: resized, height });
          await combined.getByRole("link", { name: "Open full graph" }).waitFor();
          await auditView(page, "resized dashboard", resized);
        }
        await page.setViewportSize({ width, height });
      }

      // The overview link and the Powered by Artery credit live on the console chrome (the More sheet on phones).
      const chrome = await page.evaluate(() => ({
        about: document.querySelector(".rail-about")?.getAttribute("href") || null,
        credit: document.querySelector(".rail-foot .credit")?.getAttribute("href") || null,
      }));
      check(chrome.about === "/overview", `${width}px the Watchpost wordmark links to the overview page`);
      check(/arterysystems\.com/.test(chrome.credit || ""), `${width}px Powered by Artery is in the console footer`);

      if (width <= 400) {
        const pad = await page.evaluate(() => ({ pad: parseFloat(getComputedStyle(document.querySelector("#main")).paddingBottom),
          bar: document.querySelector("#tabbar").getBoundingClientRect().height }));
        check(pad.pad >= pad.bar, `${width}px main clears the tab bar (padding ${pad.pad} >= ${pad.bar})`);
        check(await page.isVisible("#strip .strip-home"), `${width}px the status strip carries the Watchpost logo`);
      }

      if (width <= 400) {
        const more = page.locator("#tab-more");
        await more.click();
        if (process.env.UI_SCREENSHOTS) {
          await page.screenshot({ path: path.join(process.env.UI_SCREENSHOTS, `more-${width}.png`), animations: "disabled" });
        }
        check(await page.evaluate(() => document.activeElement.matches("#nav button") && document.activeElement.checkVisibility()),
          `${width}px More focuses a visible tool`);
        await page.locator('#tabbar button[data-view="dashboard"]').click();
        check(await more.getAttribute("aria-expanded") === "false" && !await page.locator("#main").evaluate(node => node.inert),
          `${width}px tapping the current tab closes More and restores the dashboard`);
        await more.click();
      }
      // Sign out opens the operator sign-in card; Back returns to the live console with a fresh demo session.
      await page.click("#logout");
      await page.waitForSelector("#login-view:not([hidden])");
      check(page.url().endsWith("#signin"), `${width}px sign out opens the operator sign-in card`);
      await page.click("#landing-back");
      await page.waitForSelector("body.authed");
      check(demoPosts === 2, `${width}px returning to the live view opens a fresh demo session (${demoPosts})`);

      // The website-style overview page resolves.
      await page.goto(`${base}overview`);
      await page.waitForSelector("main#main");
      check((await page.title()).includes("Watchpost"), `${width}px /overview resolves`);

      check(!errors.length, `${width}px no JS errors${errors.length ? `: ${errors.join(" | ")}` : ""}`);
      await ctx.close();
    }
  } finally {
    demo.proc.kill("SIGTERM");
    fs.rmSync(demo.dir, { recursive: true, force: true });
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
