import { Link } from "react-router";
import { request, type RemediationItem } from "../api";
import { useChange, useScan } from "../hooks";
import { useSession } from "../session";
import { ErrorBox } from "./ui";

/** Starts tracking a finding or path, or leads to the item that tracks it. */
export function TrackButton({ kind, id, item }: { kind: "finding" | "path"; id: string; item: number | null }) {
  const scan = useScan();
  const { can } = useSession();
  const change = useChange(() => request<RemediationItem>("POST", "/remediation", { body: { scan_id: scan.id, kind, key: id } }));
  if (item !== null) {
    return (
      <Link className="button" to={`/remediation?item=${item}`}>
        Open remediation item
      </Link>
    );
  }
  if (!can("analyst")) return null;
  return (
    <>
      <button type="button" className="primary" disabled={change.isPending} onClick={() => change.mutate(undefined)}>
        Track remediation
      </button>
      {change.error && <ErrorBox error={change.error} />}
    </>
  );
}
