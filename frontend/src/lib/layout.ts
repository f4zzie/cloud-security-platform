/**
 * Layered left-to-right layout: every edge that closes no cycle points right, long edges bend
 * around the columns between, and the order inside a column is chosen to reduce crossings.
 */

export interface LayoutEdge {
  id: string;
  source: string;
  target: string;
}
export interface Placed {
  x: number;
  y: number;
}
export interface Layout {
  nodes: Map<string, Placed>;
  /** Points an edge passes through, from the border of its source to the border of its target. */
  edges: Map<string, Placed[]>;
  width: number;
  height: number;
}
export interface Size {
  nodeWidth: number;
  nodeHeight: number;
  columnGap: number;
  rowGap: number;
}

export const SIZE: Size = { nodeWidth: 172, nodeHeight: 64, columnGap: 48, rowGap: 16 };

/** Edges that lead back to a node on the current walk. They are drawn, but do not count for columns. */
function backEdges(nodes: string[], edges: LayoutEdge[]): Set<string> {
  const out = new Map<string, LayoutEdge[]>();
  for (const edge of edges) out.set(edge.source, [...(out.get(edge.source) ?? []), edge]);
  const incoming = new Set(edges.map((e) => e.target));
  const state = new Map<string, "open" | "done">();
  const back = new Set<string>();
  const visit = (node: string): void => {
    state.set(node, "open");
    for (const edge of out.get(node) ?? []) {
      const seen = state.get(edge.target);
      if (seen === "open") back.add(edge.id);
      else if (!seen) visit(edge.target);
    }
    state.set(node, "done");
  };
  for (const node of [...nodes.filter((n) => !incoming.has(n)), ...nodes]) if (!state.has(node)) visit(node);
  return back;
}

function columns(nodes: string[], edges: LayoutEdge[], back: Set<string>): Map<string, number> {
  const forward = edges.filter((e) => !back.has(e.id));
  const column = new Map(nodes.map((n) => [n, 0]));
  // Longest path; without back edges this settles after at most one round per node.
  for (let round = 0, changed = true; changed && round <= nodes.length; round++) {
    changed = false;
    for (const { source, target } of forward) {
      const wanted = (column.get(source) ?? 0) + 1;
      if (wanted > (column.get(target) ?? 0)) {
        column.set(target, wanted);
        changed = true;
      }
    }
  }
  // Pull starting points next to what they lead to, so that edges stay short.
  const incoming = new Set(forward.map((e) => e.target));
  for (const node of nodes) {
    const next = forward.filter((e) => e.source === node).map((e) => column.get(e.target) ?? 0);
    if (!incoming.has(node) && next.length) column.set(node, Math.min(...next) - 1);
  }
  return column;
}

export function layout(nodeIds: string[], edges: LayoutEdge[], size: Size = SIZE): Layout {
  const back = backEdges(nodeIds, edges);
  const column = columns(nodeIds, edges, back);
  const count = Math.max(0, ...column.values()) + 1;
  const layers: string[][] = Array.from({ length: count }, () => []);
  for (const node of nodeIds) layers[column.get(node) ?? 0]?.push(node);

  // Chains of helper points let long edges pass between the nodes of the columns they cross.
  const links: [string, string][] = [];
  const chains = new Map<string, string[]>();
  for (const edge of edges) {
    const from = column.get(edge.source) ?? 0;
    const to = column.get(edge.target) ?? 0;
    const step = Math.sign(to - from);
    const chain = [edge.source];
    for (let c = from + step; step !== 0 && c !== to; c += step) {
      const helper = `${edge.id}@${c}`;
      layers[c]?.push(helper);
      chain.push(helper);
    }
    chain.push(edge.target);
    chains.set(edge.id, chain);
    for (let i = 1; i < chain.length; i++) links.push([chain[i - 1]!, chain[i]!]);
  }

  const neighbours = new Map<string, string[]>();
  for (const [a, b] of links) {
    neighbours.set(a, [...(neighbours.get(a) ?? []), b]);
    neighbours.set(b, [...(neighbours.get(b) ?? []), a]);
  }
  const helper = (id: string) => id.includes("@") && !column.has(id);
  const heightOf = (id: string) => (helper(id) ? size.rowGap : size.nodeHeight);
  const position = new Map<string, number>();
  const spread = (layer: string[]) => {
    let y = 0;
    for (const id of layer) {
      position.set(id, y + heightOf(id) / 2);
      y += heightOf(id) + size.rowGap;
    }
  };
  layers.forEach(spread);

  const mean = (id: string, reference: Set<string>): number => {
    const values = (neighbours.get(id) ?? []).filter((n) => reference.has(n)).map((n) => position.get(n) ?? 0);
    return values.length ? values.reduce((a, b) => a + b, 0) / values.length : (position.get(id) ?? 0);
  };
  const sweep = (order: number[], offset: number) => {
    for (const index of order) {
      const layer = layers[index];
      const reference = new Set(layers[index + offset] ?? []);
      if (!layer || !reference.size) continue;
      const wanted = new Map(layer.map((id) => [id, mean(id, reference)]));
      layer.sort((a, b) => (wanted.get(a) ?? 0) - (wanted.get(b) ?? 0));
      // Move each item towards its neighbours without overlapping the one above.
      let floor = Number.NEGATIVE_INFINITY;
      const placed = layer.map((id) => {
        const half = heightOf(id) / 2;
        const y = Math.max(wanted.get(id) ?? 0, floor + half);
        floor = y + half + size.rowGap;
        return y;
      });
      const shift = layer.reduce((sum, id, i) => sum + (wanted.get(id) ?? 0) - (placed[i] ?? 0), 0) / layer.length;
      layer.forEach((id, i) => position.set(id, (placed[i] ?? 0) + shift));
    }
  };
  const right = layers.map((_, i) => i);
  for (let round = 0; round < 8; round++) {
    sweep(right.slice(1), -1);
    sweep([...right].reverse().slice(1), 1);
  }

  const all = layers.flat();
  const top = Math.min(0, ...all.map((id) => (position.get(id) ?? 0) - heightOf(id) / 2));
  const margin = 12;
  const x = (c: number) => margin + c * (size.nodeWidth + size.columnGap);
  const y = (id: string) => (position.get(id) ?? 0) - top + margin;
  const nodes = new Map(nodeIds.map((id) => [id, { x: x(column.get(id) ?? 0), y: y(id) - size.nodeHeight / 2 }]));
  const routes = new Map<string, Placed[]>();
  for (const [id, chain] of chains) {
    const from = column.get(chain[0]!) ?? 0;
    const to = column.get(chain.at(-1)!) ?? 0;
    const step = Math.sign(to - from) || 1;
    const points: Placed[] = [{ x: x(from) + (step > 0 ? size.nodeWidth : 0), y: y(chain[0]!) }];
    chain.slice(1, -1).forEach((h, i) => {
      const left = x(from + step * (i + 1));
      const ends = [left, left + size.nodeWidth];
      for (const px of step > 0 ? ends : ends.reverse()) points.push({ x: px, y: y(h) });
    });
    points.push({ x: x(to) + (step > 0 ? 0 : size.nodeWidth), y: y(chain.at(-1)!) });
    routes.set(id, points);
  }
  // Steps between the same two nodes run side by side instead of on top of each other.
  const pairs = Map.groupBy(edges, (e) => `${e.source}\n${e.target}`);
  for (const parallel of pairs.values()) {
    parallel.forEach((edge, i) => {
      const offset = (i - (parallel.length - 1) / 2) * 20;
      routes.set(edge.id, (routes.get(edge.id) ?? []).map((p) => ({ x: p.x, y: p.y + offset })));
    });
  }
  const bottom = Math.max(0, ...all.map((id) => y(id) + heightOf(id) / 2));
  return { nodes, edges: routes, width: x(count - 1) + size.nodeWidth + margin, height: bottom + margin };
}

/** Smooth curve through the points, horizontal at each of them. */
export function curve(points: Placed[]): string {
  const [first, ...rest] = points;
  if (!first) return "";
  let previous = first;
  let out = `M${first.x},${first.y}`;
  for (const point of rest) {
    const middle = (previous.x + point.x) / 2;
    out += previous.y === point.y ? ` L${point.x},${point.y}` : ` C${middle},${previous.y} ${middle},${point.y} ${point.x},${point.y}`;
    previous = point;
  }
  return out;
}

/** A name on at most two lines, broken after a separator where possible. */
export function wrap(text: string, length: number): string[] {
  if (text.length <= length) return [text];
  const cut = (part: string) => (part.length > length ? `${part.slice(0, length - 1)}…` : part);
  const breaks = [...text.matchAll(/[-_./ :]/g)].map((m) => m.index + 1).filter((i) => i <= length && i < text.length);
  // The latest break that leaves a second line which fits, otherwise simply the latest.
  const at = breaks.filter((i) => text.length - i <= length).pop() ?? breaks.pop() ?? length;
  return [text.slice(0, at).trimEnd(), cut(text.slice(at))];
}

/** The point at ``t`` (0 to 1) of the curve between the first two points. */
export function along(points: Placed[], t: number): Placed {
  const [a, b] = points;
  if (!a || !b) return { x: 0, y: 0 };
  const near = (1 - t) ** 3;
  const far = t ** 3;
  const bend = 3 * (1 - t) * t;
  const half = (a.x + b.x) / 2;
  return { x: near * a.x + bend * half + far * b.x, y: (near + bend * (1 - t)) * a.y + (far + bend * t) * b.y };
}

/** A place for the label of each edge in its first gap, clear of the other labels if possible. */
export function labelPlaces(routes: Map<string, Placed[]>, distance = 20): Map<string, Placed> {
  const taken: Placed[] = [];
  const clear = (p: Placed) => taken.every((o) => Math.hypot(o.x - p.x, o.y - p.y) >= distance);
  const places = new Map<string, Placed>();
  for (const [id, points] of routes) {
    const options = [0.5, 0.36, 0.64, 0.24, 0.76].map((t) => along(points, t));
    const place = options.find(clear) ?? options[0]!;
    taken.push(place);
    places.set(id, place);
  }
  return places;
}
