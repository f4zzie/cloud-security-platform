import type { Asset, Override, Page, PathList } from "../api";
import { SeverityBar } from "../components/charts";
import { AssetLink, AssetTable, PathTable } from "../components/lists";
import { Empty, PageTitle, Panel, Query } from "../components/ui";
import { useApi, useScan, useScanApi } from "../hooks";
import { dateTime, number } from "../lib/format";

export function RiskPage() {
  const scan = useScan();
  const assets = useScanApi<Page<Asset>>("/assets", { limit: 15 });
  const paths = useScanApi<PathList>("/paths", { limit: 10 });
  const overrides = useApi<{ items: Override[] }>("/overrides");
  return (
    <>
      <PageTitle title="Risk">Scores from 0 to 100 order the work. They are not probabilities. Every path, finding and resource shows the factors behind its score.</PageTitle>
      <div className="grid">
        <Panel className="w6" title="Attack paths by severity">
          <SeverityBar label="Attack paths" counts={scan.summary.paths_by_severity} />
        </Panel>
        <Panel className="w6" title="Failing checks by severity">
          <SeverityBar label="Failing checks" counts={scan.summary.failing_by_severity} />
        </Panel>
        <Panel className="w12" title="Resources at highest risk" note="The higher of the worst path through a resource and its worst finding in context">
          <Query query={assets} what="resources">
            {(data) => (data.items.length ? <AssetTable assets={data.items} /> : <Empty title="This scan has no resources" />)}
          </Query>
        </Panel>
        <Panel className="w12" title="Paths at highest risk" note={`Total path risk ${number(scan.summary.total_path_risk)}`}>
          <Query query={paths} what="paths">
            {(data) => (data.items.length ? <PathTable paths={data.items} /> : <Empty title="No attack paths were found" />)}
          </Query>
        </Panel>
        <Panel className="w6" title="How scores are computed">
          <div className="stack">
            <p>
              <strong>Path</strong> = 100 × reachability × (0.30 exposure + 0.20 privilege + 0.30 sensitivity + 0.20 business impact) × (1 − 0.15 × compensating controls). Reachability falls with weaker assurance and with every further step.
            </p>
            <p>
              <strong>Finding</strong> = 100 × severity × (0.40 + 0.60 × context), where context = 0.35 on an attack path + 0.25 exposure + 0.25 sensitivity + 0.15 business impact.
            </p>
            <p>Critical starts at 70, high at 50, medium at 30, low at 10.</p>
          </div>
        </Panel>
        <Panel className="w6" title="Sensitivity set by users" note="Open a resource to set or remove a value">
          <Query query={overrides} what="overrides">
            {(data) =>
              data.items.length ? (
                <ul className="list">
                  {data.items.map((o) => (
                    <li key={o.asset_id}>
                      <AssetLink id={o.asset_id} />: sensitivity {o.sensitivity ?? "as detected"}, criticality {o.criticality ?? "from the environment"}
                      <small>
                        {o.updated_by}, {dateTime(o.updated_at)}
                        {o.note && `: ${o.note}`}
                      </small>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="muted">None. Sensitivity comes from tags and resource types.</p>
              )
            }
          </Query>
        </Panel>
      </div>
    </>
  );
}
