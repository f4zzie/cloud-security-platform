import type { Blocked, Gap } from "../api";
import { useAccountNames } from "../components/lists";
import { Empty, PageTitle, Panel, Query, Tag } from "../components/ui";
import { useScanApi } from "../hooks";
import { assetType, shortId } from "../lib/format";

export function CoveragePage() {
  const accounts = useAccountNames();
  const gaps = useScanApi<{ items: Gap[] }>("/gaps");
  const blocked = useScanApi<{ items: Blocked[] }>("/blocked");
  return (
    <>
      <PageTitle title="Coverage">What this scan could not read, and which steps would be open if a control were missing.</PageTitle>
      <Panel title="Coverage gaps" note="Checks that need this data report unknown. Paths that depend on an unreadable setting are at most conditional; paths through resources that could not be listed are missing.">
        <Query query={gaps} what="coverage gaps">
          {(data) =>
            data.items.length ? (
              <div className="table">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Account and region</th>
                      <th scope="col">Failed read</th>
                      <th scope="col">Error</th>
                      <th scope="col">Concerns</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((g, i) => (
                      <tr key={i}>
                        <td>
                          {accounts[g.account_id] ?? g.account_id}
                          <small>{g.region}</small>
                        </td>
                        <td>
                          <code>
                            {g.service}:{g.operation}
                          </code>
                        </td>
                        <td>
                          {g.code}
                          <small>{g.message}</small>
                        </td>
                        <td>
                          {g.asset_id ? <span title={g.asset_id}>{shortId(g.asset_id)}</span> : g.asset_types.map(assetType).join(", ") || "-"}
                          {g.field && <small>{g.field}</small>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty title="Every read succeeded" />
            )
          }
        </Query>
      </Panel>
      <Panel title="Steps stopped by a control" note="These steps would be possible without the named control. Keep it in place.">
        <Query query={blocked} what="stopped steps">
          {(data) =>
            data.items.length ? (
              <div className="table">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Control</th>
                      <th scope="col">From</th>
                      <th scope="col">To</th>
                      <th scope="col">Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((b, i) => (
                      <tr key={i}>
                        <td>
                          <Tag>{b.control_label}</Tag>
                        </td>
                        <td title={b.source}>{b.source_label}</td>
                        <td title={b.target}>{b.target_label}</td>
                        <td>{b.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty title="No step was stopped by a control" />
            )
          }
        </Query>
      </Panel>
    </>
  );
}
