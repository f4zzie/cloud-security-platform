import { useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import type { EdgeDetail, PathBrief, PathDetail, PathGraph, PathList, PathStep } from "../api";
import { AttackGraph } from "../components/graph";
import { AssetLink, FixBlock, useAccountNames } from "../components/lists";
import { TrackButton } from "../components/track";
import { AssuranceTag, Empty, ErrorBox, Facts, Loading, PageTitle, Pager, Panel, Query, RiskFactors, Search, Select, SeverityTag, Tag } from "../components/ui";
import { useFilters, useScan, useScanApi } from "../hooks";
import { plural, preview, sentence } from "../lib/format";

const LIMIT = 25;

export function PathsPage() {
  const scan = useScan();
  const accounts = useAccountNames();
  const [get, set] = useFilters();
  const offset = Number(get("offset")) || 0;
  const filters = { severity: get("severity"), assurance: get("assurance"), start: get("start"), target: get("target"), asset_id: get("asset") };
  const list = useScanApi<PathList>("/paths", { ...filters, q: get("q"), limit: LIMIT, offset });
  const key = get("path") || list.data?.items[0]?.key || "";
  const detail = useScanApi<PathDetail>(`/paths/${key}`, {}, { enabled: key !== "" });
  const graph = useScanApi<PathGraph>("/graph", { ...filters, limit: LIMIT });
  const single = get("view") !== "all";
  const [edge, setEdge] = useState<string | null>(null);
  const evidence = useRef<HTMLDivElement>(null);

  const path = detail.data?.key === key ? detail.data : undefined;
  const steps = path?.steps ?? [];
  const step = steps.find((s) => s.edge.id === edge || s.alternatives.some((a) => a.id === edge)) ?? steps[0];
  const own = useMemo(() => new Set(steps.map((s) => s.edge.id)), [steps]);
  const ownGraph = useMemo(
    () => ({
      nodes: [...new Map(steps.flatMap((s) => [s.source, s.target]).map((n) => [n.id, n])).values()],
      edges: steps.map((s) => s.edge),
    }),
    [steps],
  );

  const choosePath = (next: string) => {
    setEdge(null);
    set({ path: next });
  };
  const chooseEdge = (id: string) => {
    setEdge(id);
    if (own.has(id)) return;
    const through = graph.data?.edges.find((e) => e.id === id)?.paths[0];
    if (through) set({ path: through });
  };
  const change = (values: Record<string, string>) => set({ ...values, offset: "", path: "" });
  const ends = (items: { id: string; label: string }[] | undefined) => (items ?? []).map((i) => ({ value: i.id, label: i.label }));

  const graphPanel = (
                <Panel
                  title={path?.title ?? "Path"}
                  note={path?.start_condition}
                  actions={
                    <div className="toggle" role="group" aria-label="Shown in the graph">
                      <button type="button" aria-pressed={single} className={single ? "primary" : ""} onClick={() => set({ view: "" })}>
                        This path
                      </button>
                      <button type="button" aria-pressed={!single} className={single ? "" : "primary"} onClick={() => set({ view: "all" })}>
                        All matching
                      </button>
                    </div>
                  }
                >
                  {single ? (
                    detail.error ? (
                      <ErrorBox error={detail.error} />
                    ) : path ? (
                      <AttackGraph {...ownGraph} accounts={accounts} highlight={own} selected={step?.edge.id ?? null} onSelect={chooseEdge} />
                    ) : (
                      <Loading what="the path" />
                    )
                  ) : (
                    <Query query={graph} what="the graph">
                      {(g) => (
                        <>
                          {g.total_paths > g.paths.length && (
                            <p className="muted">
                              The graph shows the {g.paths.length} matching paths with the highest risk of {g.total_paths}.
                            </p>
                          )}
                          <AttackGraph nodes={g.nodes} edges={g.edges} accounts={accounts} highlight={own} selected={step?.edge.id ?? null} onSelect={chooseEdge} />
                        </>
                      )}
                    </Query>
                  )}
                </Panel>
  );

  return (
    <>
      <PageTitle title="Attack paths">
        Routes that the configuration leaves open, from where an outsider or a leaked credential starts to sensitive data or administrator access. {list.data?.disclaimer}
      </PageTitle>
      <div className="filters">
        <Search label="Search" value={get("q")} placeholder="Name or impact" onChange={(q) => change({ q })} />
        <Select label="Severity" value={get("severity")} all="Any" options={["critical", "high", "medium", "low"]} onChange={(severity) => change({ severity })} />
        <Select label="Assurance" value={get("assurance")} all="Any" options={["VALIDATED", "CONDITIONAL", "THEORETICAL"]} onChange={(assurance) => change({ assurance })} />
        <Select label="Start" value={get("start")} all="Anywhere" options={ends(list.data?.starts)} onChange={(start) => change({ start })} />
        <Select label="Target" value={get("target")} all="Any" options={ends(list.data?.targets)} onChange={(target) => change({ target })} />
        {get("asset") && (
          <button type="button" onClick={() => change({ asset: "" })}>
            Only through {get("asset").split(/[/:]/).at(-1)} ✕
          </button>
        )}
      </div>
      {list.data && !list.data.search.complete && (
        <p className="notice warn">
          The search reached its limits ({list.data.search.limits_hit.join(", ") || `${list.data.search.truncated_pairs} pairs have more routes`}). More paths may exist than are listed.
        </p>
      )}
      {scan.summary.paths > 0 && scan.summary.gaps > 0 && (
        <p className="notice">
          {plural(scan.summary.gaps, "read")} failed in this scan, so more paths may exist than are listed. See <Link to={`/scan/${scan.id}/coverage`}>Coverage</Link>.
        </p>
      )}
      <Query query={list} what="attack paths">
        {(data) =>
          data.items.length === 0 && !get("path") ? (
            <Empty title={scan.summary.paths ? "No path matches these filters" : "No attack paths were found"}>
              {!scan.summary.paths && scan.summary.gaps > 0 && "Some configuration could not be read, so this is not proof that none exist."}
            </Empty>
          ) : (
            <>
              {!single && graphPanel}
              <div className="paths">
              <Panel className="path-list" title={plural(data.total, "path")} note={data.implied ? `${data.implied} more follow from these; they are not listed, but count in the total risk` : undefined}>
                <ul>
                  {data.items.map((item) => (
                    <li key={item.key}>
                      <PathButton item={item} current={item.key === key} onClick={() => choosePath(item.key)} />
                    </li>
                  ))}
                </ul>
                <Pager total={data.total} limit={LIMIT} offset={offset} onChange={(o) => set({ offset: String(o || ""), path: "" })} />
              </Panel>
              <div>
                {single && graphPanel}
                {path && step && (
                  <>
                    <Panel title="Steps and evidence" actions={<TrackButton kind="path" id={path.key} item={path.remediation_id} />}>
                      <div className="path-detail">
                        <ol className="steps">
                          {steps.map((s) => (
                            <li key={s.position}>
                              <button
                                type="button"
                                aria-current={s === step ? "step" : undefined}
                                onClick={() => {
                                  setEdge(s.edge.id);
                                  if (evidence.current && evidence.current.getBoundingClientRect().top > window.innerHeight * 0.8) evidence.current.scrollIntoView({ block: "center" });
                                }}
                              >
                                <span className="n">{s.position}</span>
                                <span className="what">
                                  <span>{s.edge.summary}</span>
                                  <AssuranceTag value={s.edge.assurance} />
                                </span>
                              </button>
                            </li>
                          ))}
                        </ol>
                        <div className="evidence" ref={evidence} aria-live="polite">
                          <StepEvidence step={step} key={step.edge.id} />
                        </div>
                      </div>
                    </Panel>
                    <PathFacts path={path} scanId={scan.id} />
                  </>
                )}
              </div>
            </div>
            </>
          )
        }
      </Query>
    </>
  );
}

function PathButton({ item, current, onClick }: { item: PathBrief; current: boolean; onClick: () => void }) {
  return (
    <button type="button" aria-current={current ? "true" : undefined} onClick={onClick}>
      <span>{item.title}</span>
      <span className="tags">
        <SeverityTag value={item.severity} score={item.risk} />
        <AssuranceTag value={item.assurance} />
      </span>
    </button>
  );
}

function EdgeEvidence({ edge }: { edge: EdgeDetail }) {
  return (
    <>
      <h3>Evidence from the configuration</h3>
      <ul className="bullets">
        {edge.evidence.map((e, i) => (
          <li key={i}>
            {e.text}
            {e.asset_id && (
              <>
                {" "}
                (<AssetLink id={e.asset_id} />)
              </>
            )}
            {Object.keys(e.detail).length > 0 && (
              <details>
                <summary>Details</summary>
                <pre tabIndex={0}>{preview(e.detail)}</pre>
              </details>
            )}
          </li>
        ))}
      </ul>
    </>
  );
}

function StepEvidence({ step }: { step: PathStep }) {
  const { edge } = step;
  return (
    <div className="stack">
      <div className="tags">
        <strong>Step {step.position}</strong>
        <Tag>{sentence(edge.type)}</Tag>
        <AssuranceTag value={edge.assurance} />
      </div>
      <p>{edge.summary}</p>
      {edge.conditions.length > 0 && <Lines title="Only if" items={edge.conditions} />}
      {edge.prerequisites.length > 0 && <Lines title="Also needs" items={edge.prerequisites} />}
      <EdgeEvidence edge={edge} />
      {edge.permissions.length > 0 && (
        <div>
          <h3>Permissions used</h3>
          <div className="tags">
            {edge.permissions.map((p) => (
              <code key={p}>{p}</code>
            ))}
          </div>
        </div>
      )}
      {edge.reference && (
        <p>
          <a href={edge.reference} target="_blank" rel="noreferrer">
            Background on this technique
          </a>
        </p>
      )}
      {edge.fixes.length > 0 && (
        <>
          <h3>{edge.type === "NETWORK_REACH" && edge.fixes.length > 1 ? "All of these together close this step" : "Any of these closes or weakens this step"}</h3>
          {step.alternatives.length > 0 && <p className="muted">The other ways listed below stay open.</p>}
          {edge.fixes.map((f) => (
            <FixBlock key={f.id} fix={f} />
          ))}
        </>
      )}
      {step.alternatives.length > 0 && (
        <details>
          <summary>{plural(step.alternatives.length, "other way", "other ways")} to do the same step</summary>
          {step.alternatives.map((a) => (
            <div key={a.id} className="stack">
              <p>
                {a.summary} <AssuranceTag value={a.assurance} />
              </p>
              <EdgeEvidence edge={a} />
            </div>
          ))}
        </details>
      )}
    </div>
  );
}

function Lines({ title, items }: { title: string; items: string[] }) {
  return (
    <div>
      <h3>{title}</h3>
      <ul className="bullets">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </div>
  );
}

function PathFacts({ path, scanId }: { path: PathDetail; scanId: number }) {
  return (
    <>
      <Panel title="Impact and risk">
        <Facts
          items={[
            ["Impact", path.impact],
            ["Risk", <SeverityTag key="r" value={path.severity} score={path.risk} />],
            ["Assurance (the weakest step)", <AssuranceTag key="a" value={path.assurance} />],
            [
              "Affected data",
              path.affected.length ? (
                <span className="tags">
                  {path.affected.map((id) => (
                    <AssetLink key={id} id={id} />
                  ))}
                </span>
              ) : (
                "-"
              ),
            ],
          ]}
        />
        <details>
          <summary>How the risk score came about</summary>
          <RiskFactors risk={path.risk_breakdown} />
        </details>
      </Panel>
      {path.fixes.length > 0 && (
        <Panel
          title="Changes that act on this path"
          note="A step that can be done in several ways stays open until each way is closed. The what-if page computes what a change achieves."
          actions={
            <Link className="button" to={`/scan/${scanId}/what-if?fixes=${path.fixes[0]?.id}`}>
              Try in what-if
            </Link>
          }
        >
          <ul className="list">
            {path.fixes.map((f) => (
              <li key={f.id}>
                <Link to={`/scan/${scanId}/what-if?fixes=${f.id}`}>{f.title}</Link>
                {f.impact && <small>{f.impact}</small>}
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </>
  );
}
