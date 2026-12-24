import type { Blocked, Gap, Technique } from "../api";
import { useAccountNames } from "../components/lists";
import { Empty, PageTitle, Panel, Query, Tag } from "../components/ui";
import { useApi, useScanApi } from "../hooks";
import { assetType, shortId } from "../lib/format";

export function CoveragePage() {
  const accounts = useAccountNames();
  const gaps = useScanApi<{ items: Gap[] }>("/gaps");
  const techniques = useApi<{ items: Technique[]; not_covered: { permissions: string; reason: string }[] }>("/techniques");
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
      <Panel title="AWS escalation techniques that are not evaluated" note="A path that needs one of these permissions is missing from the results. Review who holds them.">
        <Query query={techniques} what="escalation techniques">
          {(data) => (
            <>
              <div className="table">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Permissions</th>
                      <th scope="col">Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.not_covered.map((n) => (
                      <tr key={n.permissions}>
                        <td>{n.permissions}</td>
                        <td>{n.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <details>
                <summary>{data.items.length} techniques are evaluated</summary>
                <div className="table">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Technique</th>
                        <th scope="col">Permissions</th>
                        <th scope="col">Also needed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.items.map((t) => (
                        <tr key={t.id}>
                          <td>
                            <a href={t.reference} target="_blank" rel="noreferrer">
                              {t.name}
                            </a>
                          </td>
                          <td>{t.permissions.join(", ")}</td>
                          <td>
                            {t.prerequisites}
                            {t.assumption && <small>Always conditional: {t.assumption}</small>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            </>
          )}
        </Query>
      </Panel>
    </>
  );
}
