import { type ReactNode, type SubmitEvent, useEffect, useId, useRef, useState } from "react";
import { ApiError, type Assurance, type Risk, type Severity } from "../api";
import { number, sentence } from "../lib/format";

export function Tag({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span className="tag" title={title}>
      {children}
    </span>
  );
}

const SEVERITY_SHAPE: Record<Severity, string> = {
  critical: "M6 0 12 6 6 12 0 6Z",
  high: "M6 1 12 11H0Z",
  medium: "M1 1h10v10H1Z",
  low: "M6 1a5 5 0 1 0 0 10A5 5 0 0 0 6 1Z",
  informational: "M0 5h12v2H0Z",
};

/** Severity by colour, shape and word. */
export function SeverityTag({ value, score }: { value: Severity; score?: number }) {
  return (
    <span className="severity" data-severity={value}>
      <svg viewBox="0 0 12 12" width="10" height="10" aria-hidden="true">
        <path d={SEVERITY_SHAPE[value]} />
      </svg>
      {score !== undefined && <b>{score}</b>}
      <span>{value === "informational" ? "info" : value}</span>
    </span>
  );
}

export const ASSURANCE: Record<Assurance, { label: string; letter: string; meaning: string }> = {
  VALIDATED: { label: "Validated", letter: "V", meaning: "Every configuration condition was evaluated and holds. Nothing was tried out." },
  CONDITIONAL: { label: "Conditional", letter: "C", meaning: "Holds if a named condition holds that the scan could not determine." },
  THEORETICAL: { label: "Theoretical", letter: "T", meaning: "Also needs something configuration cannot show, such as a software flaw." },
};

export function LineSample({ value }: { value: Assurance }) {
  return (
    <svg className="line-sample" viewBox="0 0 26 8" width="26" height="8" aria-hidden="true">
      <path className="edge-line" data-assurance={value} d="M1 4h24" />
    </svg>
  );
}

export function AssuranceTag({ value }: { value: Assurance }) {
  return (
    <span className="assurance" title={ASSURANCE[value].meaning}>
      <LineSample value={value} />
      {ASSURANCE[value].label}
    </span>
  );
}

const STATUS_MARK: Record<string, string> = { pass: "✓", fail: "✕", unknown: "?", manual: "?" };
export function StatusTag({ value }: { value: string }) {
  return (
    <span className="status" data-status={value}>
      <span aria-hidden="true">{STATUS_MARK[value] ?? "•"}</span> {value === "unknown" ? "Unknown" : sentence(value)}
    </span>
  );
}

export function Loading({ what = "data" }: { what?: string }) {
  return (
    <div className="state" role="status">
      <span className="spinner" aria-hidden="true" /> Loading {what}…
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="state empty">
      <strong>{title}</strong>
      {children && <div>{children}</div>}
    </div>
  );
}

export function ErrorBox({ error, retry }: { error: unknown; retry?: () => void }) {
  const problem = error instanceof Error ? error : new Error("Unknown error");
  return (
    <div className="error-box" role="alert">
      <div>
        <strong>{problem.message}</strong>
        {problem instanceof ApiError && problem.requestId && <small>Request {problem.requestId}</small>}
      </div>
      {retry && (
        <button type="button" onClick={retry}>
          Try again
        </button>
      )}
    </div>
  );
}

interface QueryLike<T> {
  data: T | undefined;
  error: unknown;
  isFetching?: boolean;
  refetch: () => unknown;
}

/** Loading, error and content of one request in one place. */
export function Query<T>({ query, what, children }: { query: QueryLike<T>; what?: string; children: (data: T) => ReactNode }) {
  if (query.error) return <ErrorBox error={query.error} retry={() => void query.refetch()} />;
  if (query.data === undefined) return <Loading what={what} />;
  return <>{children(query.data)}</>;
}

export function Panel({ title, note, actions, children, className = "" }: { title?: string; note?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  const id = useId();
  return (
    <section className={`panel ${className}`} aria-labelledby={title ? id : undefined}>
      {(title || actions) && (
        <header>
          <div>
            {title && <h2 id={id}>{title}</h2>}
            {note && <p>{note}</p>}
          </div>
          {actions && <div className="actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function PageTitle({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  useEffect(() => {
    document.title = `${title} - Cloud Security Posture`;
  }, [title]);
  return (
    <div className="page-title">
      <div>
        <h1>{title}</h1>
        {children && <p>{children}</p>}
      </div>
      {actions && <div className="actions">{actions}</div>}
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}

export type Option = string | { value: string; label: string };
export function Select({ label, value, options, onChange, all }: { label: string; value: string; options: readonly Option[]; onChange: (value: string) => void; all?: string }) {
  return (
    <Field label={label}>
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        {all !== undefined && <option value="">{all}</option>}
        {options.map((option) => {
          const item = typeof option === "string" ? { value: option, label: sentence(option) } : option;
          return (
            <option key={item.value} value={item.value}>
              {item.label}
            </option>
          );
        })}
      </select>
    </Field>
  );
}

/** Search box that waits for a pause in typing before it asks the server. */
export function Search({ label, value, onChange, placeholder }: { label: string; value: string; onChange: (value: string) => void; placeholder?: string }) {
  const [text, setText] = useState(value);
  const latest = useRef(onChange);
  latest.current = onChange;
  useEffect(() => setText(value), [value]);
  useEffect(() => {
    if (text === value) return;
    const timer = setTimeout(() => latest.current(text), 300);
    return () => clearTimeout(timer);
  }, [text, value]);
  return (
    <Field label={label}>
      <input type="search" value={text} placeholder={placeholder} maxLength={300} onChange={(e) => setText(e.target.value)} />
    </Field>
  );
}

export function Pager({ total, limit, offset, onChange }: { total: number; limit: number; offset: number; onChange: (offset: number) => void }) {
  if (total <= limit && offset === 0) return <p className="pager">{number(total)} in total</p>;
  return (
    <nav className="pager" aria-label="Pages">
      <button type="button" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>
        Previous
      </button>
      <span>
        {number(Math.min(offset + 1, total))} to {number(Math.min(offset + limit, total))} of {number(total)}
      </span>
      <button type="button" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>
        Next
      </button>
    </nav>
  );
}

/** Modal dialog; as `side` it is a panel at the right edge. The browser keeps the focus inside. */
export function Dialog({ title, onClose, children, side = false }: { title: string; onClose: () => void; children: ReactNode; side?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const element = ref.current;
    if (element && !element.open) element.showModal();
    return () => element?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      className={side ? "side" : ""}
      aria-labelledby={id}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClick={(event) => {
        if (event.target === ref.current) onClose();
      }}
    >
      <div className="dialog-body">
        <header>
          <h2 id={id}>{title}</h2>
          <button type="button" className="icon" aria-label="Close" onClick={onClose}>
            ✕
          </button>
        </header>
        {children}
      </div>
    </dialog>
  );
}

interface ChangeLike {
  isPending: boolean;
  error: unknown;
}
/** A form with its submit button, busy state and error. */
export function Form({ change, submit, onSubmit, children, disabled, danger }: { change: ChangeLike; submit: string; onSubmit: () => void; children?: ReactNode; disabled?: boolean; danger?: boolean }) {
  return (
    <form
      className="form"
      onSubmit={(event: SubmitEvent) => {
        event.preventDefault();
        if (!change.isPending) onSubmit();
      }}
    >
      {children}
      {change.error !== null && change.error !== undefined && <ErrorBox error={change.error} />}
      <button type="submit" className={danger ? "danger" : "primary"} disabled={disabled || change.isPending}>
        {change.isPending ? "Working…" : submit}
      </button>
    </form>
  );
}

export function Code({ children, label }: { children: string; label: string }) {
  const [state, setState] = useState<"" | "Copied" | "Copying failed">("");
  const copy = () => {
    navigator.clipboard
      .writeText(children)
      .then(() => setState("Copied"))
      .catch(() => setState("Copying failed"));
  };
  return (
    <div className="code">
      <div>
        <span>{label}</span>
        <button type="button" onClick={copy}>
          {state || "Copy"}
        </button>
      </div>
      <pre tabIndex={0}>{children}</pre>
    </div>
  );
}

/** Why a score is what it is. */
export function RiskFactors({ risk }: { risk: Risk }) {
  return (
    <table className="factors">
      <thead>
        <tr>
          <th scope="col">Factor</th>
          <th scope="col">Value</th>
          <th scope="col">Weight</th>
          <th scope="col">Reason</th>
        </tr>
      </thead>
      <tbody>
        {risk.factors.map((factor) => (
          <tr key={factor.name}>
            <td>{sentence(factor.name)}</td>
            <td>
              <span className="meter" aria-hidden="true">
                <span style={{ width: `${Math.round(factor.value * 100)}%` }} />
              </span>
              {factor.value.toFixed(2)}
            </td>
            <td>{factor.weight === null ? "multiplier" : factor.weight.toFixed(2)}</td>
            <td>{factor.reason}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="facts">
      {items.map(([name, value]) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}
