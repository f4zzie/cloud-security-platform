import { useState } from "react";
import { type ExternalFinding, type Page, request } from "../api";
import { Empty, Field, Form, PageTitle, Pager, Panel, Query, Search, Select, SeverityTag, StatusTag, Tag } from "../components/ui";
import { useApi, useChange, useFilters } from "../hooks";
import { dateTime, plural, sentence, shortId } from "../lib/format";
import { useSession } from "../session";
import { RELATIONS } from "./findings";

const LIMIT = 50;
interface Imported {
  imported: number;
  accounts: string[];
  scans_to_reanalyse: number;
}

export function ImportsPage() {
  const { can } = useSession();
  const [get, set] = useFilters();
  const offset = Number(get("offset")) || 0;
  const query = useApi<Page<ExternalFinding> & { relations: Record<string, number> }>("/external-findings", {
    q: get("q"),
    source: get("source"),
    status: get("status"),
    relation: get("relation"),
    limit: LIMIT,
    offset,
  });
  const change = (values: Record<string, string>) => set({ ...values, offset: "" });
  return (
    <>
      <PageTitle title="Scanner imports">
        Results of Prowler and Cloud Custodian. Each one is matched to a resource of the newest scan and compared with the built-in checks. Serious results that no built-in check covers raise the risk of paths through the resource.
      </PageTitle>
      {can("analyst") && (
        <div className="grid spaced">
          <Importer className="w6" title="Import from Prowler" path="/imports/prowler" files={[["file", "OCSF JSON output (.ocsf.json)"]]} />
          <Importer
            className="w6"
            title="Import from Cloud Custodian"
            path="/imports/custodian"
            files={[
              ["metadata", "metadata.json of one policy run"],
              ["resources", "resources.json of the same run"],
            ]}
          />
        </div>
      )}
      <div className="filters">
        <Search label="Search" value={get("q")} placeholder="Title, check or resource" onChange={(q) => change({ q })} />
        <Select label="Source" value={get("source")} all="Any" options={["prowler", "custodian"]} onChange={(source) => change({ source })} />
        <Select label="Status" value={get("status")} all="Any" options={["fail", "pass", "manual"]} onChange={(status) => change({ status })} />
        <Select label="Relation" value={get("relation")} all="Any" options={Object.entries(RELATIONS).map(([value, label]) => ({ value, label }))} onChange={(relation) => change({ relation })} />
      </div>
      <Panel>
        <Query query={query} what="imported results">
          {(data) =>
            data.items.length ? (
              <>
                <div className="table">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Severity</th>
                        <th scope="col">Status</th>
                        <th scope="col">Result</th>
                        <th scope="col">Resource</th>
                        <th scope="col">Compared with the built-in checks</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.items.map((f) => (
                        <tr key={f.id}>
                          <td>
                            <SeverityTag value={f.severity} />
                          </td>
                          <td>
                            <StatusTag value={f.status} />
                            {f.muted && <small>muted</small>}
                          </td>
                          <td>
                            {f.title}
                            <small>
                              {sentence(f.source)} {f.source_version}: {f.check_id}
                              {f.synthetic && ", synthetic"}
                            </small>
                            {f.message !== f.title && <small>{f.message}</small>}
                          </td>
                          <td>
                            <span title={f.resource_id}>{shortId(f.resource_id)}</span>
                            <small>
                              {f.account_id}, {f.region}
                            </small>
                          </td>
                          <td>
                            {RELATIONS[f.relation] ?? "Not compared yet"}
                            {f.native_check && <small>{f.native_check}</small>}
                            {f.raises_risk && (
                              <div>
                                <Tag>raises path risk</Tag>
                              </div>
                            )}
                            <small>
                              {f.imported_by}, {dateTime(f.imported_at)}
                            </small>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pager total={data.total} limit={LIMIT} offset={offset} onChange={(o) => set({ offset: String(o || "") })} />
              </>
            ) : (
              <Empty title="No imported results">Nothing was imported yet, or no result matches the filters.</Empty>
            )
          }
        </Query>
      </Panel>
    </>
  );
}

function Importer({ title, path, files, className }: { title: string; path: string; files: [string, string][]; className: string }) {
  const [chosen, setChosen] = useState<Record<string, File>>({});
  const [round, setRound] = useState(0);
  const change = useChange(() => {
    const body = new FormData();
    for (const [name, file] of Object.entries(chosen)) body.set(name, file);
    return request<Imported>("POST", path, { body });
  });
  return (
    <Panel title={title} className={className} note="Replaces what the same scanner reported before for these accounts">
      <Form
        change={change}
        submit="Import"
        disabled={files.some(([name]) => !chosen[name])}
        onSubmit={() =>
          change.mutate(undefined, {
            onSuccess: () => {
              setChosen({});
              setRound(round + 1);
            },
          })
        }
      >
        {files.map(([name, label]) => (
          <Field key={`${name}${round}`} label={label}>
            <input type="file" accept=".json,application/json" onChange={(e) => {
              const file = e.target.files?.[0];
              setChosen((current) => {
                const { [name]: _, ...rest } = current;
                return file ? { ...rest, [name]: file } : rest;
              });
            }} />
          </Field>
        ))}
      </Form>
      {change.data && (
        <p role="status">
          {plural(change.data.imported, "result")} imported. {change.data.scans_to_reanalyse ? "The newest scan is analysed again." : "No scan covers these accounts yet."}
        </p>
      )}
    </Panel>
  );
}
