import { type KeyboardEvent, useEffect, useMemo, useRef, useState } from "react";
import type { Assurance, GraphEdge, GraphNode } from "../api";
import { sentence } from "../lib/format";
import { curve, labelPlaces, layout, SIZE, wrap } from "../lib/layout";
import { ASSURANCE, LineSample } from "./ui";

export const NODE_TYPES: Record<string, { label: string; icon: string }> = {
  internet: { label: "Internet", icon: "M8 1a7 7 0 1 0 0 14A7 7 0 0 0 8 1M1 8h14M8 1c4 4 4 10 0 14M8 1c-4 4-4 10 0 14" },
  external_account: { label: "External account", icon: "M2 14V6l6-4 6 4v8zM6 14v-4h4v4" },
  identity_provider: { label: "Identity provider", icon: "M2 3h12v10H2zM5 8a1.5 1.5 0 1 0 3 0 1.5 1.5 0 0 0-3 0M10 7h2M10 9.500h2" },
  user: { label: "IAM user", icon: "M8 2a3 3 0 1 0 0 6 3 3 0 0 0 0-6M2.500 14c0-6 11-6 11 0z" },
  role: { label: "IAM role", icon: "M8 1l6 2.500V8c0 4-3 6-6 7-3-1-6-3-6-7V3.500z" },
  network_endpoint: { label: "Endpoint", icon: "M8 8h6M11 5l3 3-3 3M2 3h4v10H2z" },
  compute: { label: "Compute", icon: "M4 4h8v8H4zM6 1v3M10 1v3M6 12v3M10 12v3M1 6h3M1 10h3M12 6h3M12 10h3" },
  data_store: { label: "Data store", icon: "M2 4c0-3 12-3 12 0v8c0 3-12 3-12 0zM2 4c0 3 12 3 12 0M2 8c0 3 12 3 12 0" },
  secret: { label: "Secret", icon: "M3 7h10v7H3zM5 7V5a3 3 0 0 1 6 0v2M8 10v2" },
  account_admin: { label: "Administrator", icon: "M2 13h12M2 11l-1-7 4 3 3-5 3 5 4-3-1 7z" },
};

const cut = (text: string, length: number): string => (text.length > length ? `${text.slice(0, length - 1)}…` : text);

interface Props {
  nodes: GraphNode[];
  edges: GraphEdge[];
  accounts: Record<string, string>;
  /** Edges of the selected path; the others are dimmed. */
  highlight: ReadonlySet<string>;
  selected: string | null;
  onSelect: (edge: string) => void;
}

/**
 * The attack-path graph, read from left (where an attacker starts) to right (what is reached).
 * Assurance is shown by the line pattern and a letter on the line, not only by its colour.
 */
export function AttackGraph({ nodes, edges, accounts, highlight, selected, onSelect }: Props) {
  const placed = useMemo(() => layout(nodes.map((n) => n.id), edges), [nodes, edges]);
  const places = useMemo(() => labelPlaces(placed.edges), [placed]);
  const box = useRef<HTMLDivElement>(null);
  const [fit, setFit] = useState(1);
  const [zoom, setZoom] = useState<number | null>(null);
  useEffect(() => {
    const element = box.current;
    if (!element || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => setFit(Math.min(1.1, Math.max(0.6, (element.clientWidth - 2) / placed.width))));
    observer.observe(element);
    return () => observer.disconnect();
  }, [placed.width]);
  const scale = zoom ?? fit;
  const active = highlight.size > 0;
  const lit = new Set(edges.filter((e) => highlight.has(e.id)).flatMap((e) => [e.source, e.target]));
  const labels = new Map(nodes.map((n) => [n.id, n.label]));
  // Highlighted edges last, so that they lie on top.
  const ordered = [...edges].sort((a, b) => Number(highlight.has(a.id)) - Number(highlight.has(b.id)));
  const step = (factor: number) => setZoom(Math.min(2, Math.max(0.3, scale * factor)));
  const key = (event: KeyboardEvent, id: string) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      onSelect(id);
    }
  };

  return (
    <div className="graph">
      <div className="graph-bar">
        <ul className="legend" aria-label="Assurance of a step">
          {(Object.keys(ASSURANCE) as Assurance[]).map((a) => (
            <li key={a} title={ASSURANCE[a].meaning}>
              <LineSample value={a} />
              <b>{ASSURANCE[a].letter}</b> {ASSURANCE[a].label}
            </li>
          ))}
        </ul>
        <div className="zoom" role="group" aria-label="Zoom">
          <button type="button" className="icon" aria-label="Zoom out" onClick={() => step(0.8)}>
            −
          </button>
          <button type="button" onClick={() => setZoom(null)} disabled={zoom === null}>
            Fit
          </button>
          <button type="button" className="icon" aria-label="Zoom in" onClick={() => step(1.25)}>
            +
          </button>
        </div>
      </div>
      <div className="graph-box" ref={box}>
        <svg width={placed.width * scale} height={placed.height * scale} viewBox={`0 0 ${placed.width} ${placed.height}`} role="group" aria-label="Attack path graph. Each line is a step; press Enter on one to see its evidence.">
          <defs>
            {["normal", "lit", "selected"].map((kind) => (
              <marker key={kind} id={`arrow-${kind}`} className={`arrow ${kind}`} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto">
                <path d="M0 0 8 4 0 8Z" />
              </marker>
            ))}
          </defs>
          {ordered.map((edge) => {
            const points = placed.edges.get(edge.id) ?? [];
            const path = curve(points);
            const at = places.get(edge.id) ?? { x: 0, y: 0 };
            const state = selected === edge.id ? "selected" : highlight.has(edge.id) ? "lit" : "normal";
            const about = `${labels.get(edge.source)} to ${labels.get(edge.target)}: ${edge.summary}. ${ASSURANCE[edge.assurance].label}.`;
            return (
              <g key={edge.id} className={`edge ${state} ${active && state === "normal" ? "dim" : ""}`} role="button" tabIndex={0} aria-pressed={selected === edge.id} aria-label={about} onClick={() => onSelect(edge.id)} onKeyDown={(e) => key(e, edge.id)}>
                <title>{about}</title>
                <path className="hit" d={path} />
                <path className="edge-line" data-assurance={edge.assurance} d={path} markerEnd={`url(#arrow-${state})`} />
                <circle cx={at.x} cy={at.y} r="9" />
                <text x={at.x} y={at.y + 3.8} textAnchor="middle">
                  {ASSURANCE[edge.assurance].letter}
                </text>
              </g>
            );
          })}
          {nodes.map((node) => {
            const at = placed.nodes.get(node.id);
            if (!at) return null;
            const type = NODE_TYPES[node.type] ?? { label: sentence(node.type), icon: "" };
            const name = wrap(node.label.replace(/^Administrator of /, ""), 17);
            const where = accounts[node.account_id] ?? node.account_id;
            return (
              <g key={node.id} className={`node ${active && !lit.has(node.id) ? "dim" : ""}`} data-type={node.type} transform={`translate(${at.x},${at.y})`}>
                <title>{`${type.label} ${node.label}${where ? `, ${where}` : ""}`}</title>
                <rect width={SIZE.nodeWidth} height={SIZE.nodeHeight} rx="7" />
                <path className="icon-path" transform="translate(9,9)" d={type.icon} />
                <text className="name" x="33" y={name.length > 1 ? 19 : 27}>
                  {name.map((line, i) => (
                    <tspan key={i} x="33" dy={i * 17}>
                      {line}
                    </tspan>
                  ))}
                </text>
                <text className="kind" x="33" y={name.length > 1 ? 54 : 46}>
                  {cut(where && node.type !== "account_admin" ? `${type.label}, ${where}` : type.label, 21)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
