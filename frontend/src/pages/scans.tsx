import { useState } from "react";
import { Link } from "react-router";
import { type CloudAccount, request, type Scan, type System, url } from "../api";
import { Dialog, Empty, Field, Form, PageTitle, Panel, Query, Select, StatusTag, Tag } from "../components/ui";
import { useApi, useChange, useScans } from "../hooks";
import { dateTime, sentence } from "../lib/format";
import { useSession } from "../session";

function status(scan: Scan): string {
  if (scan.status === "completed") {
    if (scan.analysis_status === "ready") return "ready";
    if (scan.analysis_status === "failed") return "failed";
    return "analysing";
  }
  return scan.status;
}

export function ScansPage() {
  const { can } = useSession();
  const scans = useScans();
  const system = useApi<System>("/system");
  const [open, setOpen] = useState<"" | "new" | Scan>("");
  const again = useChange((id: number) => request("POST", `/scans/${id}/analyse`));
  return (
    <>
      <PageTitle
        title="Scans"
        actions={
          can("analyst") && (
            <button type="button" className="primary" onClick={() => setOpen("new")}>
              New scan
            </button>
          )
        }
      >
        Each scan is an unchangeable snapshot of the configuration with the analysis made from it.
      </PageTitle>
      <Panel>
        <Query query={scans} what="scans">
          {(data) =>
            data.items.length ? (
              <div className="table">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Scan</th>
                      <th scope="col">Status</th>
                      <th scope="col">Source</th>
                      <th scope="col">Collected</th>
                      <th scope="col" className="num">
                        Resources
                      </th>
                      <th scope="col" className="num">
                        Paths
                      </th>
                      <th scope="col" className="num">
                        Gaps
                      </th>
                      <th scope="col">
                        <span className="sr">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((s) => (
                      <tr key={s.id}>
                        <td>
                          {s.analysis_version > 0 ? <Link to={`/scan/${s.id}/overview`}>#{s.id} {s.label}</Link> : `#${s.id} ${s.label}`}
                          <small>
                            by {s.requested_by}, {dateTime(s.created_at)}
                          </small>
                        </td>
                        <td>
                          <StatusTag value={status(s)} />
                          {(s.progress || s.error) && <small>{s.error || s.progress}</small>}
                        </td>
                        <td>
                          {sentence(s.source === "fixture" ? "demo" : s.source)} {s.synthetic && <Tag>synthetic</Tag>}
                          <small>{s.provider}</small>
                        </td>
                        <td>{dateTime(s.collected_at)}</td>
                        <td className="num">{s.summary.assets ?? "-"}</td>
                        <td className="num">{s.summary.paths ?? "-"}</td>
                        <td className="num">{s.summary.gaps ?? "-"}</td>
                        <td>
                          <div className="actions">
                            {can("analyst") && s.status === "completed" && (
                              <>
                                <button type="button" disabled={again.isPending || status(s) === "analysing"} onClick={() => again.mutate(s.id)}>
                                  Analyse again
                                </button>
                                <a className="button" href={url(`/scans/${s.id}/snapshot`)} download>
                                  Snapshot
                                </a>
                              </>
                            )}
                            {can("admin") && !["queued", "running"].includes(s.status) && (
                              <button type="button" className="danger" onClick={() => setOpen(s)}>
                                Delete
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty title="There are no scans yet">
                {can("analyst") ? "Start with a demo snapshot of a fictional organisation, or add a cloud account." : "An analyst can start one."}
              </Empty>
            )
          }
        </Query>
        {again.error && <p role="alert">{again.error.message}</p>}
      </Panel>
      {open === "new" && (
        <Dialog title="New scan" onClose={() => setOpen("")}>
          <Query query={system} what="the options">
            {(info) => <NewScan system={info} onDone={() => setOpen("")} />}
          </Query>
        </Dialog>
      )}
      {typeof open === "object" && <DeleteScan scan={open} onDone={() => setOpen("")} />}
    </>
  );
}

function DeleteScan({ scan, onDone }: { scan: Scan; onDone: () => void }) {
  const change = useChange(() => request("DELETE", `/scans/${scan.id}`));
  return (
    <Dialog title={`Delete scan ${scan.id}?`} onClose={onDone}>
      <div className="stack">
        <p>
          The snapshot “{scan.label}” and all results from it are removed for good. Remediation items stay.
        </p>
        <Form change={change} submit="Delete scan" danger onSubmit={() => change.mutate(undefined, { onSuccess: onDone })} />
      </div>
    </Dialog>
  );
}

function NewScan({ system, onDone }: { system: System; onDone: () => void }) {
  const [kind, setKind] = useState("demo");
  const kinds = [
    { value: "demo", label: "Demo, a fictional organisation" },
    { value: "upload", label: "Upload a snapshot file" },
    ...(system.live_scans ? [{ value: "live", label: "Read cloud accounts" }] : []),
  ];
  return (
    <div className="stack">
      <Select label="Source" value={kind} options={kinds} onChange={setKind} />
      {!system.live_scans && <p className="muted">Reading cloud accounts is turned off on this server.</p>}
      {kind === "demo" && <Demo system={system} onDone={onDone} />}
      {kind === "upload" && <Upload system={system} onDone={onDone} />}
      {kind === "live" && <Live system={system} onDone={onDone} />}
    </div>
  );
}

type Props = { system: System; onDone: () => void };

function Demo({ system, onDone }: Props) {
  const [snapshot, setSnapshot] = useState(system.demo_snapshots[0]?.name ?? "");
  const change = useChange(() => request("POST", "/scans", { body: { kind: "demo", snapshot } }));
  return (
    <Form change={change} submit="Load demo snapshot" onSubmit={() => change.mutate(undefined, { onSuccess: onDone })}>
      <Select label="Snapshot" value={snapshot} options={system.demo_snapshots.map((d) => ({ value: d.name, label: d.label }))} onChange={setSnapshot} />
    </Form>
  );
}

function Upload({ system, onDone }: Props) {
  const [file, setFile] = useState<File | null>(null);
  const [label, setLabel] = useState("");
  const change = useChange(() => {
    const body = new FormData();
    if (file) body.set("file", file);
    body.set("label", label || file?.name || "Uploaded snapshot");
    return request("POST", "/scans/upload", { body });
  });
  return (
    <Form change={change} submit="Upload and analyse" disabled={!file} onSubmit={() => change.mutate(undefined, { onSuccess: onDone })}>
      <Field label="Snapshot file" hint={`JSON as exported by this product, at most ${system.max_upload_mb} MiB`}>
        <input type="file" accept=".json,application/json" required onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
      </Field>
      <Field label="Name">
        <input value={label} maxLength={200} placeholder={file?.name} onChange={(e) => setLabel(e.target.value)} />
      </Field>
    </Form>
  );
}

function Live({ system, onDone }: Props) {
  const query = useApi<{ items: CloudAccount[] }>("/accounts");
  const [chosen, setChosen] = useState<number[]>([]);
  const [lastAccessed, setLastAccessed] = useState(false);
  const [prowler, setProwler] = useState(false);
  const change = useChange(() => request("POST", "/scans", { body: { kind: "live", accounts: chosen, last_accessed: lastAccessed, prowler } }));
  return (
    <Query query={query} what="cloud accounts">
      {(data) => {
        const provider = data.items.find((a) => chosen.includes(a.id))?.provider;
        return data.items.length ? (
          <Form change={change} submit="Start reading" disabled={!chosen.length} onSubmit={() => change.mutate(undefined, { onSuccess: onDone })}>
            <fieldset className="stack">
              <legend>Accounts</legend>
              {data.items.map((a) => (
                <label key={a.id} className="check">
                  <input
                    type="checkbox"
                    checked={chosen.includes(a.id)}
                    disabled={!system.providers[a.provider] || (provider !== undefined && provider !== a.provider) || (provider !== undefined && provider !== "aws" && !chosen.includes(a.id))}
                    onChange={() => setChosen(chosen.includes(a.id) ? chosen.filter((c) => c !== a.id) : [...chosen, a.id])}
                  />
                  <span>
                    {a.name} <small>{a.provider} {a.reference}{!system.providers[a.provider] && ", the client library is not installed"}</small>
                  </span>
                </label>
              ))}
            </fieldset>
            <label className="check">
              <input type="checkbox" checked={lastAccessed} onChange={(e) => setLastAccessed(e.target.checked)} />
              <span>
                Read when permissions were last used <small>AWS only. Starts a job in IAM for each role and user, which takes longer.</small>
              </span>
            </label>
            {system.prowler_installed && (
              <label className="check">
                <input type="checkbox" checked={prowler} onChange={(e) => setProwler(e.target.checked)} />
                <span>
                  Also run Prowler <small>AWS only. Its results are related to the built-in checks.</small>
                </span>
              </label>
            )}
          </Form>
        ) : (
          <Empty title="No cloud accounts are configured">
            An administrator can add them under <Link to="/accounts">Cloud accounts</Link>.
          </Empty>
        );
      }}
    </Query>
  );
}
