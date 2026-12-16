import assert from "node:assert/strict";
import test from "node:test";
import { galaxyGroups } from "../static/graph-galaxy.js";
import { createSpaceMap, discTurn } from "../static/graph-space.js";

const near = (a, b, gap = 1e-9) => assert.ok(Math.abs(a - b) < gap, `${a} is not ${b}`);

test("a disc turns within its own outline and comes back around", () => {
  discTurn(.3, 0).forEach((v, i) => near(v, [1, 0, 0, 1][i]));
  discTurn(.3, Math.PI * 2).forEach((v, i) => near(v, [1, 0, 0, 1][i]));
  const [a, b, c, d] = discTurn(.3, 1.1);
  near(a * d - b * c, 1);
});

test("turning moves every body but pinned stars, and survives a new layout", () => {
  const nodes = [{ type: "incident", id: 0, ref: 1, caption: "Incident 1" },
    ...Array.from({ length: 6 }, (_, i) => ({ type: "alert", id: i + 1, ref: i + 1, caption: "Alert" }))];
  const edges = nodes.slice(1).map(a => ({ type: "membership", a, b: nodes[0] }));
  const groups = galaxyGroups(nodes, edges);
  for (const g of groups) g.shown = g.members;
  const space = createSpaceMap(groups, edges);
  space.layout(groups, 800, 600);
  const pinned = nodes[2];
  pinned.pinned = true; pinned.pinX = .25; pinned.pinY = .5;
  const hub = [nodes[0].x, nodes[0].y], before = [nodes[1].x, nodes[1].y];
  space.turn(1, 800, 600);
  const sway = Math.hypot(nodes[0].x - hub[0], nodes[0].y - hub[1]);
  assert.ok(sway > 0 && sway < 40, "a hub drifts a little with the rest of the sky");
  assert.deepEqual([pinned.x, pinned.y], [200, 300]);
  assert.ok(Math.hypot(nodes[1].x - before[0], nodes[1].y - before[1]) > 5);
  const turned = [nodes[1].x, nodes[1].y];
  space.layout(groups, 800, 600);
  near(nodes[1].x, turned[0]); near(nodes[1].y, turned[1]);
});
