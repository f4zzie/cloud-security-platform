import { type KeyboardEvent, useId, useState } from "react";
import type { Severity } from "../api";
import { date, number } from "../lib/format";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "informational"];

/** One whole split by severity, with a legend that carries every number. */
export function SeverityBar({ counts, label }: { counts: Partial<Record<Severity, number>>; label: string }) {
  const parts = SEVERITIES.map((s) => ({ severity: s, count: counts[s] ?? 0 })).filter((p) => p.count > 0);
  const total = parts.reduce((sum, p) => sum + p.count, 0);
  if (!total) return <p className="muted">None.</p>;
  return (
    <div className="severity-bar">
      <div className="track" role="img" aria-label={`${label}: ${parts.map((p) => `${p.count} ${p.severity}`).join(", ")}`}>
        {parts.map((p) => (
          <span key={p.severity} data-severity={p.severity} style={{ flexGrow: p.count }} title={`${p.count} ${p.severity} (${Math.round((100 * p.count) / total)}%)`} />
        ))}
      </div>
      <ul>
        {parts.map((p) => (
          <li key={p.severity}>
            <i data-severity={p.severity} aria-hidden="true" />
            <b>{p.count}</b> {p.severity}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Horizontal bars of one measure. */
export function Bars({ items, unit }: { items: { label: string; value: number }[]; unit: string }) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <ul className="bars" aria-label={unit}>
      {items.map((item) => (
        <li key={item.label} title={`${item.label}: ${number(item.value)} ${unit}`}>
          <span>{item.label}</span>
          <span className="bar">
            <i style={{ width: `${(82 * item.value) / max}%` }} aria-hidden="true" />
            <b>{number(item.value)}</b>
          </span>
        </li>
      ))}
    </ul>
  );
}

export interface Point {
  at: string;
  value: number;
  label: string;
}

function ticks(max: number): number[] {
  const raw = Math.max(1, max) / 3;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = Math.max(1, ([1, 2, 5, 10].find((n) => n * power >= raw) ?? 10) * power);
  return Array.from({ length: Math.ceil(max / step) + 1 }, (_, i) => i * step);
}

/** One measure over time: line, crosshair with tooltip, arrow keys, and the numbers as a table. */
export function Trend({ points, measure }: { points: Point[]; measure: string }) {
  const [active, setActive] = useState<number | null>(null);
  const id = useId();
  const [width, height, left, right, top, bottom] = [560, 170, 44, 52, 12, 26];
  if (points.length < 2) return <p className="muted">A trend needs at least two scans of the same accounts.</p>;
  const times = points.map((p) => new Date(p.at).getTime());
  const [first, last] = [Math.min(...times), Math.max(...times)];
  const marks = ticks(Math.max(...points.map((p) => p.value)));
  const top_value = marks.at(-1) ?? 1;
  const x = (i: number) => left + ((width - left - right) * (last === first ? i / (points.length - 1) : ((times[i] ?? 0) - first) / (last - first)));
  const y = (value: number) => height - bottom - ((height - top - bottom) * value) / top_value;
  const line = points.map((p, i) => `${i ? "L" : "M"}${x(i)},${y(p.value)}`).join("");
  const nearest = (clientX: number, box: DOMRect) => {
    const at = ((clientX - box.left) / box.width) * width;
    return points.reduce((best, _, i) => (Math.abs(x(i) - at) < Math.abs(x(best) - at) ? i : best), 0);
  };
  const keys = (event: KeyboardEvent) => {
    const move = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (!move) return;
    event.preventDefault();
    setActive((current) => Math.min(points.length - 1, Math.max(0, (current ?? (move > 0 ? -1 : points.length)) + move)));
  };
  const shown = active === null ? null : points[active];
  const end = points.at(-1)!;
  return (
    <div className="trend">
      <div className="plot">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          tabIndex={0}
          aria-labelledby={id}
          onKeyDown={keys}
          onBlur={() => setActive(null)}
          onPointerMove={(e) => setActive(nearest(e.clientX, e.currentTarget.getBoundingClientRect()))}
          onPointerLeave={() => setActive(null)}
        >
          <title id={id}>{`${measure}: ${points.map((p) => `${date(p.at)} ${p.value}`).join(", ")}`}</title>
          {marks.map((m) => (
            <g key={m}>
              <line className="grid" x1={left} x2={width - right} y1={y(m)} y2={y(m)} />
              <text className="axis" x={left - 8} y={y(m) + 4} textAnchor="end">
                {number(m)}
              </text>
            </g>
          ))}
          {points.map((p, i) =>
            i === 0 || i === points.length - 1 ? (
              <text key={p.at + p.label} className="axis" x={x(i)} y={height - 6} textAnchor={i ? "end" : "start"}>
                {date(p.at)}
              </text>
            ) : null,
          )}
          {active !== null && <line className="cross" x1={x(active)} x2={x(active)} y1={top} y2={height - bottom} />}
          <path className="area" d={`${line}L${x(points.length - 1)},${y(0)}L${x(0)},${y(0)}Z`} />
          <path className="series" d={line} />
          {points.map((p, i) => (
            <circle key={p.at + p.label} className="dot" cx={x(i)} cy={y(p.value)} r={active === i ? 6 : 4.5} />
          ))}
          <text className="value" x={x(points.length - 1) + 10} y={y(end.value) + 4}>
            {number(end.value)}
          </text>
        </svg>
        {shown && active !== null && (
          <div className="tooltip" role="status" style={{ left: `${(100 * x(active)) / width}%`, top: `${(100 * y(shown.value)) / height}%` }}>
            <b>
              {number(shown.value)} {measure.toLowerCase()}
            </b>
            <span>{date(shown.at)}</span>
            <span>{shown.label}</span>
          </div>
        )}
      </div>
      <details>
        <summary>Show as table</summary>
        <table>
          <thead>
            <tr>
              <th scope="col">Collected</th>
              <th scope="col">Scan</th>
              <th scope="col">{measure}</th>
            </tr>
          </thead>
          <tbody>
            {points.map((p) => (
              <tr key={p.at + p.label}>
                <td>{date(p.at)}</td>
                <td>{p.label}</td>
                <td>{number(p.value)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </div>
  );
}
