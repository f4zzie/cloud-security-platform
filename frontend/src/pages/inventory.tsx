import { useState } from "react";
import { Link } from "react-router";
import { type Asset, type AssetDetail, type Level, type Page, request } from "../api";
import { AssetTable, PathTable } from "../components/lists";
import { Dialog, Empty, Facts, Field, Form, PageTitle, Pager, Panel, Query, RiskFactors, Search, Select, SeverityTag, StatusTag } from "../components/ui";
import { useChange, useFilters, useScan, useScanApi } from "../hooks";
import { assetType, dateTime, plural, preview, sentence } from "../lib/format";
import { useSession } from "../session";
import { ExternalList } from "./findings";

const LIMIT = 50;
const LEVELS: Level[] = ["critical", "high", "medium", "low"];

export function InventoryPage() {
  const scan = useScan();
  const [get, set] = useFilters();
  const offset = Number(get("offset")) || 0;
  const query = useScanApi<Page<Asset> & { types: string[] }>("/assets", { q: get("q"), type: get("type"), account_id: get("account"), limit: LIMIT, offset });
  const change = (values: Record<string, string>) => set({ ...values, offset: "" });
  return (
    <>
      <PageTitle title="Inventory">Resources found by this scan with their risk, data sensitivity and the attack paths through them.</PageTitle>
      <div className="filters">
        <Search label="Search" value={get("q")} placeholder="Name or ARN" onChange={(q) => change({ q })} />
        <Select label="Type" value={get("type")} all="Any" options={(query.data?.types ?? []).map((t) => ({ value: t, label: assetType(t) }))} onChange={(type) => change({ type })} />
        <Select label="Account" value={get("account")} all="Any" options={scan.accounts.map((a) => ({ value: a.id, label: a.name || a.id }))} onChange={(account) => change({ account })} />
      </div>
      <Panel>
        <Query query={query} what="resources">
          {(data) =>
            data.items.length ? (
              <>
                <AssetTable assets={data.items} />
                <Pager total={data.total} limit={LIMIT} offset={offset} onChange={(o) => set({ offset: String(o || "") })} />
              </>
            ) : (
              <Empty title="No resource matches these filters" />
            )
          }
        </Query>
      </Panel>
      {get("asset") && <AssetDialog key={get("asset")} id={get("asset")} onClose={() => set({ asset: "" })} />}
    </>
  );
}

function AssetDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const scan = useScan();
  const { can } = useSession();
  const query = useScanApi<AssetDetail>("/asset", { asset_id: id });
  return (
    <Dialog side title={query.data?.name || "Resource"} onClose={onClose}>
      <Query query={query} what="the resource">
        {(asset) => {
          const open = asset.findings.filter((f) => f.status !== "pass");
          const passed = asset.findings.length - open.length;
          return (
            <div className="stack">
              <code>{asset.asset_id}</code>
              <Facts
                items={[
                  ["Type", assetType(asset.type)],
                  ["Account", asset.account_id],
                  ["Region", asset.region],
                  ["Risk", <SeverityTag key="r" value={asset.severity} score={asset.risk} />],
                  ["Sensitivity", `${asset.sensitivity} (${asset.sensitivity_source})`],
                  ["Environment", asset.environment],
                ]}
              />
              {Object.keys(asset.unknown).length > 0 && (
                <div className="notice warn">
                  <strong>Not readable during the scan</strong>
                  <ul className="bullets">
                    {Object.entries(asset.unknown).map(([field, reason]) => (
                      <li key={field}>
                        {field}: {reason}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {asset.paths.length > 0 && (
                <div>
                  <h3>
                    <Link to={`/scan/${scan.id}/paths?asset=${encodeURIComponent(asset.asset_id)}`}>{plural(asset.path_count, "attack path")} through it</Link>
                  </h3>
                  <PathTable paths={asset.paths.slice(0, 5)} />
                </div>
              )}
              <div>
                <h3>Checks</h3>
                <ul className="list">
                  {open.map((f) => (
                    <li key={f.fingerprint + f.message}>
                      <StatusTag value={f.status} /> <Link to={`/scan/${scan.id}/findings?finding=${f.fingerprint}`}>{f.title}</Link>
                      <small>{f.message}</small>
                    </li>
                  ))}
                  <li className="muted">{plural(passed, "check")} passed</li>
                </ul>
              </div>
              <ExternalList items={asset.external_findings} />
              {can("analyst") && <OverrideForm asset={asset} />}
              {asset.risk_breakdown && (
                <details>
                  <summary>How the risk came about</summary>
                  <RiskFactors risk={asset.risk_breakdown} />
                </details>
              )}
              <details>
                <summary>Configuration</summary>
                <pre tabIndex={0}>{preview(asset.config)}</pre>
              </details>
              <details>
                <summary>Tags ({Object.keys(asset.tags).length})</summary>
                <pre tabIndex={0}>{preview(asset.tags)}</pre>
              </details>
              <details>
                <summary>Seen in {plural(asset.versions.length, "scan")}</summary>
                <ul className="bullets">
                  {asset.versions.map((v, i) => (
                    <li key={v.scan_id}>
                      Scan {v.scan_id}, {dateTime(v.collected_at)}
                      {i > 0 && (v.version === asset.versions[i - 1]?.version ? ": unchanged" : ": changed")}
                    </li>
                  ))}
                </ul>
              </details>
            </div>
          );
        }}
      </Query>
    </Dialog>
  );
}

function OverrideForm({ asset }: { asset: AssetDetail }) {
  const [sensitivity, setSensitivity] = useState<string>(asset.override?.sensitivity ?? "");
  const [criticality, setCriticality] = useState<string>(asset.override?.criticality ?? "");
  const [note, setNote] = useState(asset.override?.note ?? "");
  const save = useChange(() =>
    request("PUT", "/overrides", { body: { asset_id: asset.asset_id, sensitivity: sensitivity || null, criticality: criticality || null, note } }),
  );
  const clear = useChange(() => request("DELETE", "/overrides", { params: { asset_id: asset.asset_id } }));
  return (
    <details open={asset.override !== null}>
      <summary>
        {asset.override
          ? `Sensitivity ${asset.override.sensitivity ?? "unchanged"}, criticality ${asset.override.criticality ?? "unchanged"}, set by ${asset.override.updated_by}`
          : "Set sensitivity or business criticality"}
      </summary>
      <div className="stack">
        <Form change={save} submit="Save and analyse again" disabled={!sensitivity && !criticality} onSubmit={() => save.mutate(undefined)}>
          <div className="row">
            <Select label="Data sensitivity" value={sensitivity} all="As detected" options={LEVELS.map((l) => ({ value: l, label: sentence(l) }))} onChange={setSensitivity} />
            <Select label="Business criticality" value={criticality} all="From the environment" options={LEVELS.map((l) => ({ value: l, label: sentence(l) }))} onChange={setCriticality} />
          </div>
          <Field label="Note">
            <input value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)} />
          </Field>
        </Form>
        {asset.override && (
          <Form change={clear} submit="Remove override" danger onSubmit={() => clear.mutate(undefined)} />
        )}
      </div>
    </details>
  );
}
