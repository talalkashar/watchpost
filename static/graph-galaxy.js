// Keep successive incident colours distinct on black, including warm and cool clouds.
const hues = [146, 215, 275, 325, 14, 174, 235, 301, 347, 31, 116, 258, 194];

// Colour communities by the incident behind each alert. An alert that has no
// incident anchors its own cloud. Shared evidence votes once per linked alert.
export function galaxyGroups(nodes, edges) {
  const parent = new Map(), votes = new Map();
  for (const { type, a, b } of edges) if (type === "membership") parent.set(a, b);
  for (const { type, a, b } of edges) {
    if (type !== "evidence") continue;
    const root = parent.get(a) || a;
    if (!votes.has(b)) votes.set(b, new Map());
    const tally = votes.get(b);
    tally.set(root, (tally.get(root) || 0) + 1);
  }
  for (const [node, tally] of votes) {
    let best, count = 0;
    for (const [root, n] of tally) {
      if (n > count || (n === count && root.id < best.id)) { best = root; count = n; }
    }
    parent.set(node, best);
  }
  const groups = new Map();
  for (const node of nodes) {
    const root = parent.get(node) || node;
    if (!groups.has(root)) {
      const seed = (root.ref ?? root.id) * 2 + Number(root.type === "incident");
      const hue = (hues[seed % hues.length] + Math.floor(seed / hues.length) * 2.4) % 360;
      groups.set(root, { root, seed, hue, members: [] });
    }
    const group = groups.get(root);
    group.members.push(node);
    node.group = group;
  }
  return [...groups.values()];
}

// Budget in CSS pixels. A Retina phone gets the same dust count as a 1x phone.
// Cumulative rounding apportions the whole allowance across filtered communities.
export function particlePlan(width, height, sizes) {
  const total = sizes.reduce((a, b) => a + b, 0);
  if (!total || width <= 0 || height <= 0) return { stars: 0, dust: sizes.map(() => 0) };
  const budget = Math.min(16000, Math.ceil(width * height / 38));
  const stars = Math.min(210, Math.ceil(budget / 38));
  let sum = 0, allocated = 0;
  const dust = sizes.map(size => {
    sum += size;
    const end = Math.round((budget - stars) * sum / total);
    const count = end - allocated;
    allocated = end;
    return count;
  });
  return { stars, dust };
}

export function galaxyMotion(elapsed, reduced) {
  const t = reduced ? 1 : Math.min(1, elapsed / 1150);
  return { bloom: 1 - (1 - t) ** 3, time: reduced ? 0 : elapsed * .001, animate: !reduced };
}
