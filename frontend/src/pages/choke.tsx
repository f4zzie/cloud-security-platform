import { useMutation } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { type Assurance, type ChokePoint, type ChokePoints, type Fix, request, type Severity } from "../api";
import { FixBlock, PathLink } from "../components/lists";
import { AssuranceTag, Empty, ErrorBox, PageTitle, Panel, Query, SeverityTag } from "../components/ui";
import { useFilters, useScan, useScanApi } from "../hooks";
import { number, plural } from "../lib/format";

function Point({ point, titles, rank }: { point: ChokePoint; titles: Record<string, string>; rank: number }) {
  const scan = useScan();
  return (
    <tr>
      <td className="num">{rank}</td>
      <td>
        <div className="stack">
          {point.fixes.map((fix) => (
            <FixBlock key={fix.id} fix={fix} />
          ))}
          <details>
            <summary>{plural(point.broken_paths.length, "path")} closed</summary>
            <ul className="bullets">
              {point.broken_paths.map((key) => (
                <li key={key}>{titles[key] ? <PathLink path={{ key, title: titles[key] }} /> : key}</li>
              ))}
            </ul>
          </details>
        </div>
      </td>
      <td className="num">{point.broken_paths.length}</td>
      <td className="num">
        {number(point.risk_removed)}
        <small>
          {number(point.risk_before)} to {number(point.risk_after)}
        </small>
      </td>
      <td className="nowrap">
        <Link to={`/scan/${scan.id}/what-if?fixes=${point.fixes.map((f) => f.id).join(",")}`}>What-if</Link>
      </td>
    </tr>
  );
}

function Points({ points, titles }: { points: ChokePoint[]; titles: Record<string, string> }) {
  return (
    <div className="table">
      <table>
        <thead>
          <tr>
            <th scope="col" className="num">
              #
            </th>
            <th scope="col">Fix</th>
            <th scope="col" className="num">
              Paths closed
            </th>
            <th scope="col" className="num">
              Risk removed
            </th>
            <th scope="col">
              <span className="sr">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {points.map((p, i) => (
            <Point key={p.fixes.map((f) => f.id).join()} point={p} titles={titles} rank={i + 1} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ChokePointsPage() {
  const query = useScanApi<ChokePoints>("/choke-points");
  return (
    <>
      <PageTitle title="Choke points">
        Fixes ranked by how much path risk they remove. Where a step can be done in several ways, the changes that close all of them count as one fix. Each fix was applied to a copy of the configuration and all paths were computed again; nothing was changed in the cloud.
      </PageTitle>
      <Query query={query} what="choke points">
        {(data) =>
          data.ranked.length === 0 ? (
            <Empty title={data.total_paths ? "No single fix closes a path" : "There are no attack paths to close"} />
          ) : (
            <>
              {!data.complete && <p className="notice warn">The time limit ended the verification early. More fixes may be worth ranking.</p>}
              <Panel title="Most effective fixes" note={`The ${data.ranked.length} most promising of ${number(data.candidates)} candidates, each verified by a full recomputation`}>
                <Points points={data.ranked} titles={data.path_titles} />
              </Panel>
              {data.plan.length > 0 && (
                <Panel title="Fixes in sequence" note="Each fix is the most effective one after those above it were made">
                  <Points points={data.plan} titles={data.path_titles} />
                </Panel>
              )}
            </>
          )
        }
      </Query>
    </>
  );
}

interface ListedFix extends Fix {
  paths: number;
}
interface Listed {
  key: string;
  title: string;
  risk: number;
  severity: Severity;
  assurance: Assurance;
}
interface Result {
  fixes: Fix[];
  removed: Listed[];
  remaining: Listed[];
  appeared: Listed[];
  risk_before: number;
  risk_after: number;
  closed_pairs: number;
  complete: boolean;
}

export function WhatIfPage() {
  const scan = useScan();
  const [get, set] = useFilters();
  const query = useScanApi<{ items: ListedFix[] }>("/fixes");
  const chosen = get("fixes").split(",").filter(Boolean);
  const [text, setText] = useState("");
  const run = useMutation({ mutationFn: (fixes: string[]) => request<Result>("POST", `/scans/${scan.id}/what-if`, { body: { fixes } }) });
  const { mutate, reset } = run;
  const wanted = get("fixes");
  // The result always belongs to the ticked fixes.
  useEffect(() => {
    const ids = wanted.split(",").filter(Boolean);
    if (ids.length) mutate(ids);
    else reset();
  }, [wanted, mutate, reset]);
  const toggle = (id: string) => set({ fixes: (chosen.includes(id) ? chosen.filter((c) => c !== id) : [...chosen, id]).join(",") });
  const match = (fix: ListedFix) => chosen.includes(fix.id) || fix.title.toLowerCase().includes(text.toLowerCase());
  return (
    <>
      <PageTitle title="What-if">Tick fixes to see which paths would close and which remain. The calculation works on a copy; nothing is changed in the cloud.</PageTitle>
      <Query query={query} what="fixes">
        {(data) =>
          data.items.length === 0 ? (
            <Empty title="There are no fixes to try, because no attack path was found" />
          ) : (
            <div className="grid">
              <Panel
                className="w5"
                title="Fixes"
                note={`${chosen.length} of ${data.items.length} ticked, at most 20`}
                actions={
                  <button type="button" disabled={!chosen.length} onClick={() => set({ fixes: "" })}>
                    Clear
                  </button>
                }
              >
                <input type="search" aria-label="Filter fixes" placeholder="Filter fixes" value={text} onChange={(e) => setText(e.target.value)} />
                <ul className="list">
                  {data.items.filter(match).map((fix) => (
                    <li key={fix.id}>
                      <label className="check">
                        <input type="checkbox" checked={chosen.includes(fix.id)} disabled={!chosen.includes(fix.id) && chosen.length >= 20} onChange={() => toggle(fix.id)} />
                        <span>
                          {fix.title}
                          <small>
                            on {plural(fix.paths, "path")}. {fix.impact}
                          </small>
                        </span>
                      </label>
                    </li>
                  ))}
                  {!data.items.some(match) && <li className="muted">No fix matches.</li>}
                </ul>
              </Panel>
              <Panel className="w7" title="Effect">
                <div aria-live="polite">
                  {run.error ? (
                    <ErrorBox error={run.error} retry={() => mutate(chosen)} />
                  ) : run.isPending ? (
                    <p className="state" role="status">
                      <span className="spinner" aria-hidden="true" /> Computing all paths again…
                    </p>
                  ) : run.data && chosen.length ? (
                    <Effect result={run.data} />
                  ) : (
                    <Empty title="Tick at least one fix" />
                  )}
                </div>
              </Panel>
            </div>
          )
        }
      </Query>
    </>
  );
}

function Effect({ result }: { result: Result }) {
  const none = result.removed.length === 0;
  return (
    <div className="stack">
      <div className="compare">
        <span className="hero">{number(result.risk_after)}</span>
        <span>
          total path risk, before {number(result.risk_before)}
          <br />
          {plural(result.removed.length, "path")} closed, {result.remaining.length + result.appeared.length} left
        </span>
      </div>
      <ul className="list" aria-label="Fixes applied">
        {result.fixes.map((fix) => (
          <li key={fix.id}>{fix.title}</li>
        ))}
      </ul>
      {none && <p className="notice">These changes close no path: other routes lead through the same places.</p>}
      {!result.complete && <p className="notice warn">The path search reached its limits, so more paths may remain.</p>}
      <PathGroup title="Closed" paths={result.removed} />
      <PathGroup title="Now visible, because a shorter variant is gone" paths={result.appeared} />
      <PathGroup title="Still open" paths={result.remaining} />
    </div>
  );
}

function PathGroup({ title, paths }: { title: string; paths: Listed[] }) {
  if (!paths.length) return null;
  return (
    <details open={paths.length <= 12}>
      <summary>
        {title} ({paths.length})
      </summary>
      <table>
        <tbody>
          {paths.map((p) => (
            <tr key={p.key}>
              <td>
                <SeverityTag value={p.severity} score={p.risk} />
              </td>
              <td>{p.title}</td>
              <td>
                <AssuranceTag value={p.assurance} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}
