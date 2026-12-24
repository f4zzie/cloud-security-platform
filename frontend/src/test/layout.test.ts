import { describe, expect, it } from "vitest";
import { curve, labelPlaces, layout, wrap, type LayoutEdge, SIZE } from "../lib/layout";

const edges = (...pairs: string[]): LayoutEdge[] => pairs.map((p, i) => ({ id: `e${i}`, source: p.charAt(0), target: p.charAt(1) }));
const place = (nodes: string, ...pairs: string[]) => layout(nodes.split(""), edges(...pairs));

function overlaps(result: ReturnType<typeof layout>): number {
  const boxes = [...result.nodes.values()];
  let count = 0;
  boxes.forEach((a, i) =>
    boxes.slice(i + 1).forEach((b) => {
      if (Math.abs(a.x - b.x) < SIZE.nodeWidth && Math.abs(a.y - b.y) < SIZE.nodeHeight) count++;
    }),
  );
  return count;
}

describe("layout", () => {
  it("puts every step to the right of the one before", () => {
    const result = place("sabt", "sa", "ab", "bt", "sb");
    const x = (n: string) => result.nodes.get(n)!.x;
    expect(x("s")).toBeLessThan(x("a"));
    expect(x("a")).toBeLessThan(x("b"));
    expect(x("b")).toBeLessThan(x("t"));
  });

  it("keeps nodes apart and inside the drawing", () => {
    const names = "sabcdefgt".split("");
    const pairs = names.slice(1, -1).flatMap((n) => [`s${n}`, `${n}t`]);
    const result = layout(names, edges(...pairs, "st", "ab", "bc"));
    expect(overlaps(result)).toBe(0);
    for (const { x, y } of result.nodes.values()) {
      expect(x).toBeGreaterThanOrEqual(0);
      expect(y).toBeGreaterThanOrEqual(0);
      expect(x + SIZE.nodeWidth).toBeLessThanOrEqual(result.width);
      expect(y + SIZE.nodeHeight).toBeLessThanOrEqual(result.height);
    }
  });

  it("copes with cycles and draws every edge", () => {
    const result = place("abct", "ab", "bc", "ca", "ct");
    expect(result.edges.size).toBe(4);
    expect(overlaps(result)).toBe(0);
    expect(result.nodes.get("t")!.x).toBeGreaterThan(result.nodes.get("c")!.x);
  });

  it("leads long edges around the nodes between", () => {
    const result = place("sabt", "sa", "ab", "bt", "st");
    const points = result.edges.get("e3")!;
    expect(points.length).toBeGreaterThan(2);
    for (const node of ["a", "b"]) {
      const box = result.nodes.get(node)!;
      const within = points.filter((p) => p.x >= box.x && p.x <= box.x + SIZE.nodeWidth);
      for (const p of within) expect(p.y < box.y || p.y > box.y + SIZE.nodeHeight).toBe(true);
    }
  });

  it("separates parallel steps between the same nodes", () => {
    const result = place("ab", "ab", "ab");
    expect(result.edges.get("e0")![0]!.y).not.toBe(result.edges.get("e1")![0]!.y);
  });

  it("keeps the labels of crossing steps apart", () => {
    const places = [...labelPlaces(place("abcd", "ac", "ad", "bc", "bd").edges).values()];
    places.forEach((a, i) => places.slice(i + 1).forEach((b) => expect(Math.hypot(a.x - b.x, a.y - b.y)).toBeGreaterThanOrEqual(20)));
  });

  it("wraps long names at separators", () => {
    expect(wrap("ci-deploy", 17)).toEqual(["ci-deploy"]);
    expect(wrap("meridian-customer-records", 17)).toEqual(["meridian-", "customer-records"]);
    expect(wrap("feedback-form (function URL)", 17)).toEqual(["feedback-form", "(function URL)"]);
    expect(wrap("x".repeat(40), 17)).toEqual(["x".repeat(17), `${"x".repeat(16)}…`]);
  });

  it("handles an empty graph and a single point", () => {
    expect(layout([], []).nodes.size).toBe(0);
    expect(curve([])).toBe("");
  });
});
