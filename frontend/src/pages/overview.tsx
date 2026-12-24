import { Link } from "react-router";
import type { Overview } from "../api";
import { Bars, SeverityBar, Trend } from "../components/charts";
import { AssetTable, PathTable, SearchLimits } from "../components/lists";
import { Empty, PageTitle, Panel, Query, SeverityTag } from "../components/ui";
import { useScanApi } from "../hooks";
import { assetType, dateTime, number, plural, sentence } from "../lib/format";

export function OverviewPage() {
  const query = useScanApi<Overview>("/overview");
  return <Query query={query}>{(data) => <Content data={data} />}</Query>;
}

function Content({ data }: { data: Overview }) {
  const { scan, best_fix: fix } = data;
  const s = scan.summary;
  const base = `/scan/${scan.id}`;
  const first = data.trend.at(-2);
  const previous = data.previous_scan_id ? data.trend.find((t) => t.scan_id === data.previous_scan_id) : first;
  const delta = previous ? s.total_path_risk - previous.path_risk : 0;
  const types = Object.entries(s.assets_by_type);
  const shown = types.slice(0, 7).map(([type, value]) => ({ label: assetType(type), value }));
  const rest = types.slice(7).reduce((sum, [, value]) => sum + value, 0);
  if (rest) shown.push({ label: "Other types", value: rest });
  return (
    <>
      <PageTitle title="Overview">
        {scan.accounts.map((a) => a.name || a.id).join(", ")}. Configuration of {dateTime(scan.collected_at)}. {data.disclaimer}
      </PageTitle>
      <SearchLimits search={s.search} />
      <div className="grid">
        <div className="w4 stack tight">
        <Panel title="Total path risk" note="Sum of the worst path between each start and target">
          <p className="hero">{number(s.total_path_risk)}</p>
          {previous && data.previous_scan_id && (
            <p>
              {delta === 0 ? "Unchanged since" : `${number(Math.abs(delta))} ${delta < 0 ? "lower" : "higher"} than`} the scan before.{" "}
              <Link to={`${base}/history`}>What changed</Link>
            </p>
          )}
        </Panel>
        <Panel title="Most effective fix" note="Verified by computing all paths again on a changed copy">
          {fix ? (
            <div className="stack">
              {fix.fixes.map((f) => (
                <strong key={f.id}>{f.title}</strong>
              ))}
              <p>
                Closes {plural(fix.broken_paths.length, "path")} and lowers the path risk from {number(fix.risk_before)} to {number(fix.risk_after)}.
              </p>
              <div>
                <Link className="button" to={`${base}/choke-points`}>
                  Compare fixes
                </Link>
              </div>
            </div>
          ) : (
            <p className="muted">No fix candidates.</p>
          )}
        </Panel>
        </div>
        <Panel className="w8" title="Path risk over time" note="Scans of the same accounts">
          <Trend measure="Path risk" points={data.trend.map((t) => ({ at: t.collected_at, value: t.path_risk, label: t.label }))} />
        </Panel>
        <Panel className="w4" title="Attack paths" actions={<Link to={`${base}/paths`}>Open</Link>}>
          <p className="figure">{number(s.paths)}</p>
          <SeverityBar label="Attack paths" counts={s.paths_by_severity} />
          <p className="muted">
            {Object.entries(s.paths_by_assurance)
              .map(([name, count]) => `${count} ${name.toLowerCase()}`)
              .join(", ")}
          </p>
        </Panel>
        <Panel className="w4" title="Failing checks" actions={<Link to={`${base}/findings?status=fail`}>Open</Link>}>
          <p className="figure">{number(s.findings.fail ?? 0)}</p>
          <SeverityBar label="Failing checks" counts={s.failing_by_severity} />
          <p className="muted">
            {number(s.findings.pass ?? 0)} passed, {number(s.findings.unknown ?? 0)} could not be determined
          </p>
        </Panel>
        <Panel className="w4" title="Coverage gaps" actions={<Link to={`${base}/coverage`}>Open</Link>}>
          <p className="figure">{number(s.gaps)}</p>
          <p className="muted">
            {s.gaps ? "Reads that failed. What depends on them is reported as unknown, never as passed." : "Every read succeeded."}
          </p>
          <p className="muted">{plural(Object.values(s.blocked_by).reduce((a, b) => a + b, 0), "step")} were stopped by a control.</p>
        </Panel>
        <Panel className="w8" title="Highest risk paths" actions={<Link to={`${base}/paths`}>All paths</Link>}>
          {data.top_paths.length ? (
            <PathTable paths={data.top_paths} />
          ) : (
            <Empty title="No attack paths were found">{s.gaps > 0 && "Some configuration could not be read, so this is not proof that none exist."}</Empty>
          )}
        </Panel>
        <div className="w4 stack tight">
          <Panel title="Highest risk findings">
            <ul className="list">
              {data.top_findings.map((f) => (
                <li key={f.fingerprint}>
                  <SeverityTag value={f.severity} score={f.risk} /> <Link to={`${base}/findings?finding=${f.fingerprint}`}>{f.title}</Link>
                </li>
              ))}
              {!data.top_findings.length && <li className="muted">No failing checks.</li>}
            </ul>
          </Panel>
          <Panel title="Remediation" actions={<Link to={`/remediation?scope=${scan.scope}`}>Open</Link>}>
            {Object.keys(data.remediation).length ? (
              <ul className="list">
                {Object.entries(data.remediation).map(([status, count]) => (
                  <li key={status}>
                    {sentence(status)}: <b>{count}</b>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted">Nothing is tracked yet. Start from a path or finding.</p>
            )}
          </Panel>
        </div>
        <Panel className="w8" title="Resources at highest risk" actions={<Link to={`${base}/risk`}>Risk</Link>}>
          <AssetTable assets={data.top_assets} />
        </Panel>
        <div className="w4">
          <Panel title="Resources by type" note={`${number(s.assets)} in total`}>
            <Bars unit="resources" items={shown} />
          </Panel>
        </div>
      </div>
    </>
  );
}
