import { ApiError, type Assurance, type Finding, type Json, type Severity, type TrendPoint } from "../api";
import { Link } from "react-router";
import { Trend } from "../components/charts";
import { AssetLink } from "../components/lists";
import { AssuranceTag, Empty, PageTitle, Panel, Query, Select, SeverityTag, Tag } from "../components/ui";
import { useFilters, useScan, useScanApi, useScans } from "../hooks";
import { assetType, date, dateTime, number, plural, preview, sentence, shortId } from "../lib/format";

interface Brief {
  asset_id: string;
  type: string;
  name: string;
  account_id: string;
}
interface ChangedPath {
  key: string;
  title: string;
  risk: number;
  severity: Severity;
  assurance: Assurance;
  steps: string[];
}
type ChangedFinding = Finding & { now?: string };
interface Diff {
  before: { id: number; label: string; collected_at: string };
  after: { id: number; label: string; collected_at: string };
  assets: { added: Brief[]; removed: Brief[]; changed: (Brief & { fields: { field: string; before: Json; after: Json; permission: boolean }[] })[] };
  findings: { new: ChangedFinding[]; resolved: ChangedFinding[]; undetermined: ChangedFinding[] };
  paths: { new: ChangedPath[]; closed: ChangedPath[]; rescored: { key: string; title: string; before: number; after: number }[]; unchanged: number };
  gaps: { new: GapBrief[]; closed: GapBrief[] };
  path_risk: { before: number; after: number };
}
interface GapBrief {
  account_id: string;
  region: string;
  service: string;
  operation: string;
  code: string;
}

export function HistoryPage() {
  const scan = useScan();
  const scans = useScans();
  const [get, set] = useFilters();
  const trend = useScanApi<{ items: TrendPoint[] }>("/trend");
  const query = useScanApi<Diff>("/history", { before: get("before") });
  const others = (scans.data?.items ?? []).filter((s) => s.scope === scan.scope && s.id !== scan.id && s.analysis_version > 0);
  const none = query.error instanceof ApiError && query.error.status === 404;
  return (
    <>
      <PageTitle title="History">Differences between two scans of the same accounts.</PageTitle>
      <Panel title="Over time">
        <Query query={trend} what="the trend">
          {(data) => (
            <div className="grid">
              <div className="w6">
                <h3>Path risk</h3>
                <Trend measure="Path risk" points={data.items.map((t) => ({ at: t.collected_at, value: t.path_risk, label: t.label }))} />
              </div>
              <div className="w6">
                <h3>Failing checks</h3>
                <Trend measure="Failing checks" points={data.items.map((t) => ({ at: t.collected_at, value: t.failing, label: t.label }))} />
              </div>
            </div>
          )}
        </Query>
      </Panel>
      {others.length > 0 && (
        <div className="filters">
          <Select label="Compare with" value={get("before")} all="The scan before this one" options={others.map((s) => ({ value: String(s.id), label: `#${s.id} ${s.label}, ${date(s.collected_at)}` }))} onChange={(before) => set({ before })} />
        </div>
      )}
      {none ? <Empty title="There is no earlier scan of the same accounts" /> : <Query query={query} what="the comparison">{(diff) => <Changes diff={diff} />}</Query>}
    </>
  );
}

function PathChanges({ title, why, paths, link }: { title: string; why: string; paths: ChangedPath[]; link: number }) {
  return (
    <Panel title={`${title} (${paths.length})`}>
      {paths.length ? (
        <ul className="list">
          {paths.map((p) => (
            <li key={p.key}>
              <span className="tags">
                <SeverityTag value={p.severity} score={p.risk} /> <Link to={`/scan/${link}/paths?path=${p.key}`}>{p.title}</Link> <AssuranceTag value={p.assurance} />
              </span>
              <small>
                {why}: {p.steps.filter(Boolean).join("; ")}
              </small>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">None.</p>
      )}
    </Panel>
  );
}

function Changes({ diff }: { diff: Diff }) {
  const change = diff.path_risk.after - diff.path_risk.before;
  const same = plural(diff.paths.unchanged, "path") + (diff.paths.unchanged === 1 ? " is" : " are");
  return (
    <>
      <Panel title={`${diff.before.label} compared with ${diff.after.label}`} note={`${dateTime(diff.before.collected_at)} and ${dateTime(diff.after.collected_at)}`}>
        <div className="compare">
          <span className="figure">
            {number(diff.path_risk.before)} to {number(diff.path_risk.after)}
          </span>
          <span>
            total path risk ({change > 0 ? "+" : ""}
            {number(change)}). {same} unchanged.
          </span>
        </div>
      </Panel>
      <PathChanges title="New attack paths" why="Because of" paths={diff.paths.new} link={diff.after.id} />
      <PathChanges title="Closed attack paths" why="No longer possible" paths={diff.paths.closed} link={diff.before.id} />
      {diff.paths.rescored.length > 0 && (
        <Panel title={`Same paths with another risk (${diff.paths.rescored.length})`} note="Besides the configuration, sensitivity settings and imported scanner results influence the score">
          <ul className="list">
            {diff.paths.rescored.map((p) => (
              <li key={p.key}>
                {p.title}: {p.before} to {p.after}
              </li>
            ))}
          </ul>
        </Panel>
      )}
      <Panel title={`Changed resources (${diff.assets.changed.length})`} note={`${diff.assets.added.length} added, ${diff.assets.removed.length} removed`}>
        <div className="change-list">
          {diff.assets.changed.map((asset) => (
            <details key={asset.asset_id}>
              <summary>
                {asset.name} ({assetType(asset.type)}): {asset.fields.map((f) => sentence(f.field)).join(", ")}{" "}
                {asset.fields.some((f) => f.permission) && <Tag>permissions</Tag>}
              </summary>
              {asset.fields.map((f) => (
                <div key={f.field}>
                  <h3>{sentence(f.field)}</h3>
                  <div className="before-after">
                    <pre tabIndex={0} aria-label="Before">
                      {preview(f.before)}
                    </pre>
                    <pre tabIndex={0} aria-label="After">
                      {preview(f.after)}
                    </pre>
                  </div>
                </div>
              ))}
            </details>
          ))}
          {(["added", "removed"] as const).map(
            (kind) =>
              diff.assets[kind].length > 0 && (
                <div key={kind}>
                  <h3>{sentence(kind)}</h3>
                  <ul className="bullets">
                    {diff.assets[kind].map((a) => (
                      <li key={a.asset_id}>
                        {kind === "added" ? <AssetLink id={a.asset_id} name={a.name} /> : a.name} ({assetType(a.type)})
                      </li>
                    ))}
                  </ul>
                </div>
              ),
          )}
        </div>
      </Panel>
      <Panel title="Findings">
        {(
          [
            ["new", "New"],
            ["resolved", "Resolved"],
            ["undetermined", "Failed before, now unknown"],
          ] as const
        ).map(([kind, label]) => (
          <div key={kind} className="stack">
            <h3>
              {label} ({diff.findings[kind].length})
            </h3>
            <ul className="bullets">
              {diff.findings[kind].map((f) => (
                <li key={f.fingerprint}>
                  {f.title}, {shortId(f.asset_id)}: {f.message}
                  {f.now && <small> Now: {f.now}</small>}
                </li>
              ))}
            </ul>
          </div>
        ))}
      </Panel>
      {diff.gaps.new.length + diff.gaps.closed.length > 0 && (
        <Panel title="Coverage gaps" note="With new gaps, a missing path or finding may only be invisible">
          {(["new", "closed"] as const).map((kind) => (
            <div key={kind}>
              <h3>
                {sentence(kind)} ({diff.gaps[kind].length})
              </h3>
              <ul className="bullets">
                {diff.gaps[kind].map((g, i) => (
                  <li key={i}>
                    {g.account_id}, {g.region}: {g.service}:{g.operation} ({g.code})
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </Panel>
      )}
    </>
  );
}
