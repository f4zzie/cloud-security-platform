import { url } from "../api";
import { PageTitle, Panel } from "../components/ui";
import { useScan } from "../hooks";

export function ReportsPage() {
  const scan = useScan();
  const link = (params: Record<string, string>) => url(`/scans/${scan.id}/report`, params);
  const files: [string, string, Record<string, string>][] = [
    ["HTML", "Summary, best fixes, paths with evidence, failing checks and coverage gaps, for reading and printing", { format: "html" }],
    ["JSON", "Everything in the HTML report, for other programs", { format: "json" }],
    ["CSV, attack paths", "One line per path", { format: "csv", kind: "paths" }],
    ["CSV, findings", "One line per check result, including passed and unknown", { format: "csv", kind: "findings" }],
    ["CSV, resources", "The inventory with risk and sensitivity", { format: "csv", kind: "assets" }],
  ];
  return (
    <>
      <PageTitle title="Reports">Downloads about scan {scan.id}, {scan.label}. {scan.synthetic && "They are marked as synthetic data."}</PageTitle>
      <Panel>
        <ul className="list">
          {files.map(([name, about, params]) => (
            <li key={name} className="row">
              <div className="field" style={{ flex: "1 1 320px" }}>
                <strong>{name}</strong>
                <small>{about}</small>
              </div>
              <a className="button" href={link(params)} download aria-label={`Download ${name}`}>
                Download
              </a>
            </li>
          ))}
        </ul>
      </Panel>
    </>
  );
}
