import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext } from "react";
import { useSearchParams } from "react-router";
import { type Params, request, type Scan, type ScanList, type Summary } from "./api";

export function useApi<T>(path: string, params: Params = {}, options: { enabled?: boolean; refetchInterval?: number | false } = {}) {
  return useQuery({
    queryKey: [path, params],
    queryFn: () => request<T>("GET", path, { params }),
    placeholderData: keepPreviousData,
    ...options,
  });
}

const working = (scan: Scan): boolean =>
  ["queued", "running"].includes(scan.status) || (scan.status === "completed" && ["pending", "running"].includes(scan.analysis_status));

/** The scan list. It refreshes itself while something is being worked on. */
export function useScans() {
  return useQuery({
    queryKey: ["/scans", {}],
    queryFn: () => request<ScanList>("GET", "/scans", { params: { limit: 200 } }),
    refetchInterval: (query) => (query.state.data?.items.some(working) ? 1500 : false),
  });
}

export type AnalysedScan = Scan & { summary: Summary };
export const ScanContext = createContext<AnalysedScan | null>(null);

export function useScan(): AnalysedScan {
  const scan = useContext(ScanContext);
  if (!scan) throw new Error("This page needs a scan");
  return scan;
}

/** Data of the selected scan. A new analysis has a new version and is therefore read again. */
export function useScanApi<T>(path: string, params: Params = {}, options: { enabled?: boolean } = {}) {
  const scan = useScan();
  return useQuery({
    queryKey: ["scan", scan.id, scan.analysis_version, path, params],
    queryFn: () => request<T>("GET", `/scans/${scan.id}${path}`, { params }),
    placeholderData: (previous, query) => (query?.queryKey[1] === scan.id && query.queryKey[3] === path ? previous : undefined),
    ...options,
  });
}

/** A change on the server. Everything shown is read again afterwards. */
export function useChange<Result, Input>(run: (input: Input) => Promise<Result>) {
  const client = useQueryClient();
  return useMutation({ mutationFn: run, onSuccess: () => client.invalidateQueries() });
}

/** Filters live in the address, so a view can be bookmarked and shared. */
export function useFilters(): [(name: string) => string, (changes: Record<string, string>) => void] {
  const [params, setParams] = useSearchParams();
  const get = useCallback((name: string) => params.get(name) ?? "", [params]);
  const set = useCallback(
    (changes: Record<string, string>) =>
      setParams(
        (current) => {
          const next = new URLSearchParams(current);
          for (const [name, value] of Object.entries(changes)) {
            if (value) next.set(name, value);
            else next.delete(name);
          }
          return next;
        },
        { replace: true },
      ),
    [setParams],
  );
  return [get, set];
}
