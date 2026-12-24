import type { ExternalFinding, Finding, FindingDetail, Page } from "../api";
import { AssetLink, useAccountNames } from "../components/lists";
import { TrackButton } from "../components/track";
import { Code, Dialog, Empty, Facts, PageTitle, Pager, Panel, Query, RiskFactors, Search, Select, SeverityTag, StatusTag, Tag } from "../components/ui";
import { useFilters, useScan, useScanApi } from "../hooks";
import { preview, sentence } from "../lib/format";

const LIMIT = 50;

export function FindingsPage() {
  const accounts = useAccountNames();
  const scan = useScan();
  const [get, set] = useFilters();
  const offset = Number(get("offset")) || 0;
  const query = useScanApi<Page<Finding>>("/findings", {
    q: get("q"),
    status: get("status"),
    severity: get("severity"),
    check_id: get("check"),
    account_id: get("account"),
    limit: LIMIT,
    offset,
  });
  const change = (values: Record<string, string>) => set({ ...values, offset: "" });
  return (
    <>
      <PageTitle title="Findings">
        Results of the built-in checks. The risk puts the severity of a finding into the context of its resource: paths, exposure, sensitivity and environment. Unknown means that the data needed could not be read.
      </PageTitle>
      <div className="filters">
        <Search label="Search" value={get("q")} placeholder="Check, resource or message" onChange={(q) => change({ q })} />
        <Select label="Status" value={get("status")} all="Any" options={["fail", "unknown", "pass"]} onChange={(status) => change({ status })} />
        <Select label="Severity" value={get("severity")} all="Any" options={["critical", "high", "medium", "low", "informational"]} onChange={(severity) => change({ severity })} />
        <Select label="Account" value={get("account")} all="Any" options={scan.accounts.map((a) => ({ value: a.id, label: a.name || a.id }))} onChange={(account) => change({ account })} />
        {get("check") && (
          <button type="button" onClick={() => change({ check: "" })}>
            Check {get("check")} ✕
          </button>
        )}
      </div>
      <Panel>
        <Query query={query} what="findings">
          {(data) =>
            data.items.length ? (
              <>
                <div className="table">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Risk</th>
                        <th scope="col">Status</th>
                        <th scope="col">Finding</th>
                        <th scope="col">Resource</th>
                        <th scope="col">Account</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.items.map((f) => (
                        <tr key={f.fingerprint + f.message}>
                          <td>
                            <SeverityTag value={f.severity} score={f.status === "fail" ? f.risk : undefined} />
                          </td>
                          <td>
                            <StatusTag value={f.status} />
                          </td>
                          <td>
                            <button type="button" className="link" onClick={() => set({ finding: f.fingerprint })}>
                              {f.title}
                            </button>
                            <small>{f.message}</small>
                          </td>
                          <td>
                            <AssetLink id={f.asset_id} />
                          </td>
                          <td>
                            {accounts[f.account_id] ?? f.account_id}
                            <small>{f.region}</small>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pager total={data.total} limit={LIMIT} offset={offset} onChange={(o) => set({ offset: String(o || "") })} />
              </>
            ) : (
              <Empty title="No finding matches these filters" />
            )
          }
        </Query>
      </Panel>
      {get("finding") && <FindingDialog id={get("finding")} onClose={() => set({ finding: "" })} />}
    </>
  );
}

function FindingDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const query = useScanApi<FindingDetail>(`/findings/${id}`);
  const [, set] = useFilters();
  return (
    <Dialog side title={query.data?.title ?? "Finding"} onClose={onClose}>
      <Query query={query} what="the finding">
        {(f) => (
          <div className="stack">
            <div className="tags">
              <StatusTag value={f.status} />
              <SeverityTag value={f.severity} />
              {f.risk_breakdown && <Tag>risk {f.risk}</Tag>}
              {f.status === "fail" && <TrackButton kind="finding" id={f.fingerprint} item={f.remediation_id} />}
            </div>
            <p>{f.message}</p>
            <Facts
              items={[
                ["Resource", <AssetLink key="a" id={f.asset_id} name={f.asset_id} />],
                ["Account", f.account_id],
                ["Region", f.region],
                [
                  "Check",
                  <button key="c" type="button" className="link" onClick={() => set({ finding: "", check: f.check_id, offset: "" })}>
                    {f.check_id}
                  </button>,
                ],
              ]}
            />
            {f.check && (
              <>
                {typeof f.check.rationale === "string" && (
                  <div>
                    <h3>Why it matters</h3>
                    <p>{f.check.rationale}</p>
                  </div>
                )}
                {typeof f.check.remediation === "string" && (
                  <div>
                    <h3>Remediation</h3>
                    <p>{f.check.remediation}</p>
                  </div>
                )}
                {typeof f.check.cli === "string" && f.check.cli && <Code label="AWS CLI, review before use">{f.check.cli}</Code>}
                {typeof f.check.terraform === "string" && f.check.terraform && <Code label="Terraform">{f.check.terraform}</Code>}
                {typeof f.check.reference === "string" && f.check.reference && (
                  <a href={f.check.reference} target="_blank" rel="noreferrer">
                    Documentation
                  </a>
                )}
              </>
            )}
            {Object.keys(f.evidence).length > 0 && (
              <div>
                <h3>Evidence</h3>
                <pre tabIndex={0}>{preview(f.evidence)}</pre>
              </div>
            )}
            {f.risk_breakdown && (
              <div>
                <h3>How the risk came about</h3>
                <RiskFactors risk={f.risk_breakdown} />
              </div>
            )}
            <ExternalList items={f.external_findings} />
          </div>
        )}
      </Query>
    </Dialog>
  );
}

export const RELATIONS: Record<string, string> = {
  confirms: "Agrees with the built-in check",
  contradicts: "Disagrees with the built-in check",
  fills_gap: "Answers what the built-in check could not determine",
  new: "Not covered by a built-in check",
  unmatched: "The resource is not in the newest scan",
};

export function ExternalList({ items }: { items: ExternalFinding[] }) {
  if (!items.length) return null;
  return (
    <div>
      <h3>From other scanners</h3>
      <ul className="list">
        {items.map((e) => (
          <li key={e.id}>
            <span className="tags">
              <StatusTag value={e.status} /> <Tag>{sentence(e.source)}</Tag>
            </span>
            {e.title}
            <small>
              {RELATIONS[e.relation] ?? "Not related yet"}
              {e.raises_risk && ". Raises the risk of paths through this resource"}
            </small>
          </li>
        ))}
      </ul>
    </div>
  );
}
