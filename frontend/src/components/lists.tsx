/** Tables and small pieces that several pages share. */
import { Link } from "react-router";
import type { Asset, Fix, PathBrief, SearchState } from "../api";
import { useScan } from "../hooks";
import { assetType, plural, shortId } from "../lib/format";
import { AssuranceTag, Code, SeverityTag } from "./ui";

export function useAccountNames(): Record<string, string> {
  return Object.fromEntries(useScan().accounts.map((a) => [a.id, a.name || a.id]));
}

const LIMITS: Record<string, string> = {
  arrivals_per_node: "some resources can be reached in more ways than are followed",
  max_steps: "some routes are longer than the longest one followed",
};

/** Says when the list of paths is not complete, and why. */
export function SearchLimits({ search }: { search: SearchState }) {
  if (search.complete) return null;
  const reasons = search.limits_hit.map((name) => LIMITS[name] ?? name);
  if (search.truncated_pairs) reasons.push(`${plural(search.truncated_pairs, "pair")} of start and target ${search.truncated_pairs === 1 ? "has" : "have"} more routes`);
  return <p className="notice warn">More paths may exist than are listed: {reasons.join("; ")}.</p>;
}

export function AssetLink({ id, name }: { id: string; name?: string }) {
  const scan = useScan();
  return (
    <Link to={`/scan/${scan.id}/inventory?asset=${encodeURIComponent(id)}`} title={id}>
      {name || shortId(id)}
    </Link>
  );
}

export function PathLink({ path }: { path: { key: string; title: string } }) {
  const scan = useScan();
  return <Link to={`/scan/${scan.id}/paths?path=${path.key}`}>{path.title}</Link>;
}

export function PathTable({ paths }: { paths: PathBrief[] }) {
  return (
    <div className="table">
      <table>
        <thead>
          <tr>
            <th scope="col">Risk</th>
            <th scope="col">Path</th>
            <th scope="col">Assurance</th>
            <th scope="col" className="num">
              Steps
            </th>
          </tr>
        </thead>
        <tbody>
          {paths.map((path) => (
            <tr key={path.key}>
              <td>
                <SeverityTag value={path.severity} score={path.risk} />
              </td>
              <td>
                <PathLink path={path} />
                <small>{path.impact}</small>
              </td>
              <td>
                <AssuranceTag value={path.assurance} />
              </td>
              <td className="num">{path.steps}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function AssetTable({ assets }: { assets: Asset[] }) {
  const accounts = useAccountNames();
  return (
    <div className="table">
      <table>
        <thead>
          <tr>
            <th scope="col">Risk</th>
            <th scope="col">Resource</th>
            <th scope="col">Account</th>
            <th scope="col">Sensitivity</th>
            <th scope="col">Environment</th>
            <th scope="col" className="num">
              Paths
            </th>
          </tr>
        </thead>
        <tbody>
          {assets.map((asset) => (
            <tr key={asset.asset_id}>
              <td>
                <SeverityTag value={asset.severity} score={asset.risk} />
              </td>
              <td>
                <AssetLink id={asset.asset_id} name={asset.name} />
                <small>{assetType(asset.type)}</small>
              </td>
              <td>
                {accounts[asset.account_id] ?? asset.account_id}
                <small>{asset.region}</small>
              </td>
              <td title={asset.sensitivity_source}>{asset.sensitivity}</td>
              <td>{asset.environment}</td>
              <td className="num">{asset.path_count}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** A proposed change with the text to apply it by hand. The product never applies it. */
export function FixBlock({ fix }: { fix: Fix }) {
  return (
    <div className="stack">
      <div>
        <strong>{fix.title}</strong>
        {fix.impact && <small>{fix.impact}</small>}
      </div>
      {(fix.cli || fix.terraform) && (
        <details>
          <summary>How to apply it</summary>
          <div className="stack">
            {fix.cli && <Code label="AWS CLI, review before use">{fix.cli}</Code>}
            {fix.terraform && <Code label="Terraform">{fix.terraform}</Code>}
          </div>
        </details>
      )}
    </div>
  );
}
