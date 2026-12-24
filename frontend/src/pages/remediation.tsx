import { useState } from "react";
import { Link } from "react-router";
import { type Page, type RemediationItem, request } from "../api";
import { Dialog, Empty, Facts, Field, Form, PageTitle, Pager, Panel, Query, Select, SeverityTag } from "../components/ui";
import { useApi, useChange, useFilters, useScans } from "../hooks";
import { date, dateTime, sentence } from "../lib/format";
import { useSession } from "../session";

const LIMIT = 50;
const STATUSES = ["open", "in_progress", "accepted_risk", "fixed"] as const;

function state(item: RemediationItem): string {
  if (item.awaiting_confirmation) return "Reported fixed, a later scan has to confirm it";
  if (item.status === "fixed") return `Fixed, confirmed by scan ${item.confirmed_scan_id}`;
  if (item.status === "accepted_risk") return `Accepted until ${date(item.accepted_until)}${item.acceptance_expired ? " (expired)" : ""}`;
  return sentence(item.status);
}

export function RemediationPage() {
  const [get, set] = useFilters();
  const offset = Number(get("offset")) || 0;
  const query = useApi<Page<RemediationItem>>("/remediation", { status: get("status"), scope: get("scope"), limit: LIMIT, offset });
  return (
    <>
      <PageTitle title="Remediation">Tracked paths and findings. People report progress; only a later scan confirms that something is fixed.</PageTitle>
      <div className="filters">
        <Select label="Status" value={get("status")} all="Any" options={STATUSES} onChange={(status) => set({ status, offset: "" })} />
        {get("scope") && (
          <button type="button" onClick={() => set({ scope: "", offset: "" })}>
            Only the selected accounts ✕
          </button>
        )}
      </div>
      <Panel>
        <Query query={query} what="remediation items">
          {(data) =>
            data.items.length ? (
              <>
                <div className="table">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Risk</th>
                        <th scope="col">Item</th>
                        <th scope="col">Status</th>
                        <th scope="col">Assignee</th>
                        <th scope="col">Updated</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.items.map((item) => (
                        <tr key={item.id}>
                          <td>
                            <SeverityTag value={item.severity} score={item.risk} />
                          </td>
                          <td>
                            <button type="button" className="link" onClick={() => set({ item: String(item.id) })}>
                              {item.title}
                            </button>
                            <small>{item.kind === "path" ? "Attack path" : "Finding"}</small>
                          </td>
                          <td>{state(item)}</td>
                          <td>{item.assignee || "-"}</td>
                          <td className="nowrap">{dateTime(item.updated_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pager total={data.total} limit={LIMIT} offset={offset} onChange={(o) => set({ offset: String(o || "") })} />
              </>
            ) : (
              <Empty title={get("status") ? "No item has this status" : "Nothing is tracked yet"}>Open an attack path or a finding and choose Track remediation.</Empty>
            )
          }
        </Query>
      </Panel>
      {get("item") && <ItemDialog key={get("item")} id={get("item")} onClose={() => set({ item: "" })} />}
    </>
  );
}

function ItemDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const query = useApi<RemediationItem>(`/remediation/${id}`);
  const scans = useScans();
  const { can } = useSession();
  return (
    <Dialog side title="Remediation item" onClose={onClose}>
      <Query query={query} what="the item">
        {(item) => {
          const scan = scans.data?.items.find((s) => s.scope === item.scope && s.analysis_version > 0);
          return (
            <div className="stack">
              <strong>{item.title}</strong>
              <Facts
                items={[
                  ["Status", state(item)],
                  ["Risk when created", <SeverityTag key="r" value={item.severity} score={item.risk} />],
                  ["Assignee", item.assignee || "-"],
                  ["Created", `${item.created_by}, ${dateTime(item.created_at)}`],
                ]}
              />
              {scan && !(item.status === "fixed" && item.confirmed_scan_id) && (
                <p>
                  <Link to={item.kind === "path" ? `/scan/${scan.id}/paths?path=${item.key}` : `/scan/${scan.id}/findings?finding=${item.key}`}>Open it in scan {scan.id}</Link>
                </p>
              )}
              {can("analyst") && <ItemForm key={item.updated_at} item={item} />}
              <h3>History</h3>
              <ul className="list">
                {[...(item.events ?? [])].reverse().map((e, i) => (
                  <li key={i}>
                    {sentence(e.status)}
                    {e.note && `: ${e.note}`}
                    <small>
                      {e.actor}, {dateTime(e.at)}
                    </small>
                  </li>
                ))}
              </ul>
            </div>
          );
        }}
      </Query>
    </Dialog>
  );
}

function ItemForm({ item }: { item: RemediationItem }) {
  const [status, setStatus] = useState<string>(item.status);
  const [assignee, setAssignee] = useState(item.assignee);
  const [until, setUntil] = useState(item.accepted_until?.slice(0, 10) ?? "");
  const [note, setNote] = useState("");
  const accepting = status === "accepted_risk";
  const change = useChange(() =>
    request("PATCH", `/remediation/${item.id}`, {
      body: {
        // The status is sent only when it changes, because setting it starts a new confirmation.
        ...(status !== item.status || accepting ? { status } : {}),
        ...(assignee !== item.assignee ? { assignee } : {}),
        ...(accepting ? { accepted_until: `${until}T23:59:59Z` } : {}),
        note,
      },
    }),
  );
  return (
    <Form change={change} submit="Save" onSubmit={() => change.mutate(undefined)}>
      <div className="row">
        <Select label="Status" value={status} options={STATUSES.map((s) => ({ value: s, label: s === "fixed" ? "Fixed, to be confirmed by a scan" : sentence(s) }))} onChange={setStatus} />
        <Field label="Assignee">
          <input value={assignee} maxLength={64} onChange={(e) => setAssignee(e.target.value)} />
        </Field>
      </div>
      {accepting && (
        <Field label="Accepted until" hint="At most one year ahead. Afterwards the item opens again.">
          <input type="date" required value={until} onChange={(e) => setUntil(e.target.value)} />
        </Field>
      )}
      <Field label={accepting ? "Reason" : "Note"}>
        <textarea required={accepting} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
      </Field>
    </Form>
  );
}
