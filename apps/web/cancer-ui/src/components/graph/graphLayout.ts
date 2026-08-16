/**
 * Pure layout utilities for the SVG call graph visualizer.
 * No external dependencies — all plain TypeScript.
 */

export interface LayoutNode {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
}

const NODE_W = 140;
const NODE_H = 38;

/**
 * Simple force-directed layout.
 * Runs `iterations` steps of repulsion + attraction + gravity.
 * Suitable for graphs up to ~150 nodes in a single synchronous pass.
 */
export function forceLayout(
  ids: string[],
  edges: { source: string; target: string }[],
  width = 800,
  height = 500,
  iterations = 120,
): Map<string, { x: number; y: number }> {
  const n = ids.length;
  if (n === 0) return new Map();

  const pos = new Map<string, { x: number; y: number }>();

  // Initialize on a circle so initial state is deterministic
  ids.forEach((id, i) => {
    const angle = (2 * Math.PI * i) / n;
    pos.set(id, {
      x: width / 2 + (Math.min(width, height) / 3) * Math.cos(angle),
      y: height / 2 + (Math.min(width, height) / 3) * Math.sin(angle),
    });
  });

  const k = Math.sqrt((width * height) / Math.max(n, 1)) * 0.9;

  for (let iter = 0; iter < iterations; iter++) {
    const disp = new Map<string, { x: number; y: number }>();
    ids.forEach((id) => disp.set(id, { x: 0, y: 0 }));

    // Repulsion between all pairs
    for (let i = 0; i < ids.length; i++) {
      for (let j = i + 1; j < ids.length; j++) {
        const u = pos.get(ids[i])!;
        const v = pos.get(ids[j])!;
        const dx = u.x - v.x;
        const dy = u.y - v.y;
        const d = Math.sqrt(dx * dx + dy * dy) + 0.01;
        const f = (k * k) / d;
        const du = disp.get(ids[i])!;
        const dv = disp.get(ids[j])!;
        du.x += (dx / d) * f;
        du.y += (dy / d) * f;
        dv.x -= (dx / d) * f;
        dv.y -= (dy / d) * f;
      }
    }

    // Attraction along edges
    for (const { source, target } of edges) {
      const u = pos.get(source);
      const v = pos.get(target);
      if (!u || !v) continue;
      const dx = u.x - v.x;
      const dy = u.y - v.y;
      const d = Math.sqrt(dx * dx + dy * dy) + 0.01;
      const f = (d * d) / k;
      const du = disp.get(source);
      const dv = disp.get(target);
      if (du) {
        du.x -= (dx / d) * f;
        du.y -= (dy / d) * f;
      }
      if (dv) {
        dv.x += (dx / d) * f;
        dv.y += (dy / d) * f;
      }
    }

    // Gravity toward center
    const cx = width / 2;
    const cy = height / 2;
    for (const id of ids) {
      const p = pos.get(id)!;
      const d = disp.get(id)!;
      d.x += (cx - p.x) * 0.01;
      d.y += (cy - p.y) * 0.01;
    }

    // Apply displacement with cooling
    const t = Math.max(2, 80 - iter * 0.7);
    for (const id of ids) {
      const p = pos.get(id)!;
      const d = disp.get(id)!;
      const len = Math.sqrt(d.x * d.x + d.y * d.y) + 0.01;
      p.x += (d.x / len) * Math.min(len, t);
      p.y += (d.y / len) * Math.min(len, t);
      // Clamp within canvas bounds with padding
      p.x = Math.max(NODE_W / 2 + 10, Math.min(width - NODE_W / 2 - 10, p.x));
      p.y = Math.max(NODE_H / 2 + 10, Math.min(height - NODE_H / 2 - 10, p.y));
    }
  }

  return pos;
}

/**
 * Compute layout nodes from ids + edges using forceLayout.
 */
export function computeForceLayout(
  ids: string[],
  edges: { source: string; target: string }[],
  width: number,
  height: number,
): LayoutNode[] {
  const pos = forceLayout(ids, edges, width, height);
  return ids.map((id) => {
    const p = pos.get(id) ?? { x: width / 2, y: height / 2 };
    return { id, x: p.x - NODE_W / 2, y: p.y - NODE_H / 2, width: NODE_W, height: NODE_H };
  });
}

/**
 * Neighborhood layout: selected function in center, callers left, callees right.
 */
export function computeNeighborhoodLayout(
  selectedId: string,
  callerIds: string[],
  calleeIds: string[],
  width: number,
  height: number,
): LayoutNode[] {
  const nodes: LayoutNode[] = [];
  const cx = width / 2;
  const cy = height / 2;

  // Center node
  nodes.push({ id: selectedId, x: cx - NODE_W / 2, y: cy - NODE_H / 2, width: NODE_W, height: NODE_H });

  // Callers on left
  const callerX = Math.max(NODE_W / 2 + 20, cx - 230);
  callerIds.forEach((id, i) => {
    const totalH = callerIds.length * (NODE_H + 16) - 16;
    const startY = cy - totalH / 2;
    nodes.push({
      id,
      x: callerX - NODE_W / 2,
      y: startY + i * (NODE_H + 16),
      width: NODE_W,
      height: NODE_H,
    });
  });

  // Callees on right
  const calleeX = Math.min(width - NODE_W / 2 - 20, cx + 230);
  calleeIds.forEach((id, i) => {
    const totalH = calleeIds.length * (NODE_H + 16) - 16;
    const startY = cy - totalH / 2;
    nodes.push({
      id,
      x: calleeX - NODE_W / 2,
      y: startY + i * (NODE_H + 16),
      width: NODE_W,
      height: NODE_H,
    });
  });

  return nodes;
}

export { NODE_W, NODE_H };
