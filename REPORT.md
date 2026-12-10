# Watchpost globe and graph

[Pull request 166](https://github.com/talalkashar/watchpost/pull/166) targets `main` from `globe-graph-sharp-1210`.

The dashboard's first globe frame took 219 ms on desktop and 220 ms on mobile with a warm local cache. A cold Fast 3G run with 4x CPU slowdown improved by 1.18 s on desktop and 1.11 s on mobile.

## Before and after

| Viewport and profile | First frame before | First frame after | Idle globe FPS before | Idle globe FPS after |
| --- | ---: | ---: | ---: | ---: |
| 1440 × 900, warm | 290 ms | 219 ms | 28.3 | 60.0 |
| 1440 × 900, cold Fast 3G and 4x CPU | 4,343 ms | 3,164 ms | 20.1 | 46.7 |
| 390 × 844, warm | 312 ms | 220 ms | 42.5 | 47.3 |
| 390 × 844, cold Fast 3G and 4x CPU | 4,297 ms | 3,186 ms | 28.2 | 32.5 |

The baseline was commit `1be68db`. Both versions ran through `./start.sh` on loopback with the same 393 synthetic events from seed 7. A fresh headless Playwright Chromium shell opened a local demo viewer session before navigation. Desktop used DPR 1, mobile DPR 2. Warm runs primed the browser cache with one dashboard visit. Cold runs disabled cache and used 150 ms latency, 1.6 Mbps down and 750 kbps up. Each table cell represents one recorded run per version and profile.

First frame is measured from navigation start to the first animation callback after the visible globe submitted its textured Earth and route overlay. This is a browser paint estimate. FPS counts actual route-overlay redraws during the final 2.5 seconds with the camera untouched and idle motion enabled. These figures describe this Mac's headless renderer. Real device GPU performance and hosted service wake-up times can differ.

### Map bytes and requests

Encoded response-body bytes from the cold runs, excluding HTTP headers. The scope includes the map controller, flat-map script, globe and group modules, textures, investigation data and geo lookup. Shared console CSS, app code, summary calls and the event stream are outside these totals.

| Resources | Before requests | Before bytes | After requests | After bytes |
| --- | ---: | ---: | ---: | ---: |
| Map and renderer scripts, both widths | 6 | 157,720 | 6 | 24,819 |
| Investigation and geo responses, both widths | 2 | 7,578 | 2 | 7,578 |
| First Earth imagery, both widths | 2 | 50,012 | 1 | 41,764 |
| **Scripts, data and first imagery** | **10** | **215,310** | **9** | **74,161** |
| Additional textures at idle, desktop | 5 | 1,016,712 | 1 | 172,028 |
| Additional textures at idle, mobile | 5 | 326,462 | 1 | 172,028 |
| **Desktop total** | **15** | **1,232,022** | **10** | **246,189** |
| **Mobile total** | **15** | **541,772** | **10** | **246,189** |

At both widths the warm visits transferred 7,578 body bytes across these resources. Static assets revalidated with empty response bodies. Browser Resource Timing reported 12,078 transferred bytes including estimated header overhead before and 10,578 after. Per-request names, timings and sizes are in the eight JSON files under `/tmp/watchpost-visual-1210/`, named by version, viewport width and profile, for example `before-1440-3g.json`.

## What changed

- **Globe startup.** Previously the scene waited for the investigation response and an idle callback, then fetched the orbit module and Three.js (133,084 compressed bytes). The two Earth image requests began together only after the library loaded. On the throttled desktop trace, the first images started at 3.65 s. The map now fetches its renderer alongside the investigation, starts as soon as the stage mounts and adds routes when data arrives. A small WebGL 2 shader projects a single Earth atlas using the same camera basis as the overlay. The first atlas request began at 2.64 s.
- **Earth detail.** The atlases combine the existing day, night, relief, ocean and cloud imagery. The first draw uses 1024 pixels across. The renderer requests 2048 or 4096 only when the projected pixel footprint needs it. Data Saver keeps the small atlas. The stage keeps its progress timer and SVG flat-map fallback.
- **Graph sharpness.** Fixed-size dust tiles and 96-pixel node sprites were magnified on zoom. Spiral grains now retain their coordinates and render as batched circles. Nodes render as circles, squares, diamonds or hexagons. Text and links draw in screen coordinates. The camera also keeps outer incidents reachable at 8x.
- **Resolution and styling.** Both views resize their backing stores when CSS dimensions or display density change, with DPR capped at 2. The old globe cap was 1.5. The new globe has a single route stroke, a thin limb and native-resolution labels. The scanlines, background sky download and stacked route glows are gone.
- **Motion.** Idle rotation changed from 1.15 to 1.725 degrees per second. Regular beams changed from 0.24 to 0.36 trips per second, or 4.17 s to 2.78 s per trip. Event flashes changed from 1.40 s to 0.93 s per trip. Each speed increased by 50%. Reduced motion freezes rotation and beams.

## Visual checks

The screenshot sets use a selected Emberfield route, then follow the incident link to Graph. Globe maximum is 4.5x and Graph maximum is 8x. The PNGs retain the capture device's pixel density.

| Version and viewport | View | 1x | 4x | Maximum |
| --- | --- | --- | --- | --- |
| Before, 1440 | Globe | [globe-1440-1x.png](/tmp/watchpost-visual-1210/before/globe-1440-1x.png) | [globe-1440-4x.png](/tmp/watchpost-visual-1210/before/globe-1440-4x.png) | [globe-1440-max.png](/tmp/watchpost-visual-1210/before/globe-1440-max.png) |
| Before, 1440 | Graph | [graph-1440-1x.png](/tmp/watchpost-visual-1210/before/graph-1440-1x.png) | [graph-1440-4x.png](/tmp/watchpost-visual-1210/before/graph-1440-4x.png) | [graph-1440-max.png](/tmp/watchpost-visual-1210/before/graph-1440-max.png) |
| Before, 390 | Globe | [globe-390-1x.png](/tmp/watchpost-visual-1210/before/globe-390-1x.png) | [globe-390-4x.png](/tmp/watchpost-visual-1210/before/globe-390-4x.png) | [globe-390-max.png](/tmp/watchpost-visual-1210/before/globe-390-max.png) |
| Before, 390 | Graph | [graph-390-1x.png](/tmp/watchpost-visual-1210/before/graph-390-1x.png) | [graph-390-4x.png](/tmp/watchpost-visual-1210/before/graph-390-4x.png) | [graph-390-max.png](/tmp/watchpost-visual-1210/before/graph-390-max.png) |
| After, 1440 | Globe | [globe-1440-1x.png](/tmp/watchpost-visual-1210/after/globe-1440-1x.png) | [globe-1440-4x.png](/tmp/watchpost-visual-1210/after/globe-1440-4x.png) | [globe-1440-max.png](/tmp/watchpost-visual-1210/after/globe-1440-max.png) |
| After, 1440 | Graph | [graph-1440-1x.png](/tmp/watchpost-visual-1210/after/graph-1440-1x.png) | [graph-1440-4x.png](/tmp/watchpost-visual-1210/after/graph-1440-4x.png) | [graph-1440-max.png](/tmp/watchpost-visual-1210/after/graph-1440-max.png) |
| After, 390 | Globe | [globe-390-1x.png](/tmp/watchpost-visual-1210/after/globe-390-1x.png) | [globe-390-4x.png](/tmp/watchpost-visual-1210/after/globe-390-4x.png) | [globe-390-max.png](/tmp/watchpost-visual-1210/after/globe-390-max.png) |
| After, 390 | Graph | [graph-390-1x.png](/tmp/watchpost-visual-1210/after/graph-390-1x.png) | [graph-390-4x.png](/tmp/watchpost-visual-1210/after/graph-390-4x.png) | [graph-390-max.png](/tmp/watchpost-visual-1210/after/graph-390-max.png) |

All 14 top-level console pages were opened with a synthetic admin session at 390, 1440 and 2560 pixels wide. The pass found no document-level horizontal overflow or uncaught page errors. Full viewport captures are in `/tmp/watchpost-visual-1210/audit/`. Contact sheets are available for [390 pixels](/tmp/watchpost-visual-1210/audit/sheet-390.jpg), [1440 pixels](/tmp/watchpost-visual-1210/audit/sheet-1440.jpg) and [2560 pixels](/tmp/watchpost-visual-1210/audit/sheet-2560.jpg).

## Scope and remaining limits

- The cold desktop trace still spent about 2.17 s reaching the dashboard summary and mounting the populated map. Session startup, server caching and backend response work are outside this front-end change.
- Terrain is photographic and has a finite 4096-pixel source. Markers, lines, labels and the sphere outline are drawn at the active backing resolution. Obtaining additional geographic detail at maximum zoom would require higher-resolution imagery or tiles.
- Existing source textures and the vendored Three.js file remain in the repository. The globe no longer requests the library or the separate source layers.

## Files changed

| Area | Files |
| --- | --- |
| Globe and stage | `static/orbit.js`, `static/hero-stage.js`, `static/map-view.js`, `static/orbit.css`, `static/landing.css` |
| Rendering and camera | `static/canvas-size.js`, `static/graph.js`, `static/graph-space.js`, `static/graph-camera.js` |
| Imagery | `static/textures/earth-atlas-1024.webp`, `earth-atlas-2048.webp`, `earth-atlas-4096.webp`, `static/textures/SOURCES.md` |
| Front-end checks | `scripts/ui_check.js`, `tests/canvas-size.test.mjs`, `tests/globe-stall.test.mjs`, `tests/graph-camera.test.mjs`, `tests/test_dashboard.py` |
| Report | `REPORT.md` |

## Tests

- `SERIAL=1 ./run_tests.sh` completed successfully. Of 2,010 Python tests, 2,009 passed and the Windows forwarder integration test skipped because PowerShell was unavailable. All 27 smoke steps passed.
- `node --test tests/*.test.mjs` passed all 16 tests, including display-density changes without CSS resize, the 2x backing-store cap, high-zoom camera bounds, first globe while data is pending and the stall fallback.
- `node scripts/ui_check.js` passed all 610 browser checks. These include actual rendered node hits, touch and keyboard actions, incident links, reduced-motion camera and beam stability, DPR 3 capped at 2, a stalled renderer, slow progress and WebGL unavailable. The private and public fixture servers ran sequentially.
