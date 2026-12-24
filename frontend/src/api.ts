/** Typed access to the API. Every request goes through `request`. */

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type Assurance = "VALIDATED" | "CONDITIONAL" | "THEORETICAL";
export type Role = "viewer" | "analyst" | "admin";
export type Level = "critical" | "high" | "medium" | "low";
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export interface SessionInfo {
  user: { username: string; role: Role };
  csrf_token: string;
}
export interface Page<T> {
  items: T[];
  total: number;
}
export interface Summary {
  assets: number;
  assets_by_type: Record<string, number>;
  gaps: number;
  findings: Partial<Record<"pass" | "fail" | "unknown", number>>;
  failing_by_severity: Partial<Record<Severity, number>>;
  paths: number;
  paths_by_severity: Partial<Record<Severity, number>>;
  paths_by_assurance: Partial<Record<Assurance, number>>;
  total_path_risk: number;
  implied_paths: number;
  blocked_by: Record<string, number>;
  search: SearchState;
}
export interface SearchState {
  complete: boolean;
  limits_hit: string[];
  truncated_pairs: number;
}
export interface Scan {
  id: number;
  status: "queued" | "running" | "completed" | "failed" | "interrupted";
  analysis_status: string;
  analysis_version: number;
  label: string;
  source: "fixture" | "upload" | "live";
  provider: string;
  synthetic: boolean;
  scope: string;
  requested_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  collected_at: string | null;
  progress: string;
  error: string;
  description: string;
  regions: string[];
  summary: Partial<Summary>;
  accounts: { id: string; name: string; org_state: string; org_id: string | null }[];
}
export interface ScanList extends Page<Scan> {
  latest_id: number | null;
}
export interface Factor {
  name: string;
  value: number;
  weight: number | null;
  reason: string;
}
export interface Risk {
  score: number;
  severity: Severity;
  factors: Factor[];
}
export interface PathBrief {
  key: string;
  title: string;
  start_node: string;
  target_node: string;
  assurance: Assurance;
  risk: number;
  severity: Severity;
  start_condition: string;
  impact: string;
  affected: string[];
  steps: number;
}
export interface GraphNode {
  id: string;
  type: string;
  label: string;
  account_id: string;
  region: string;
  asset_id: string | null;
  attributes: Record<string, Json>;
}
export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: string;
  assurance: Assurance;
  summary: string;
  technique: string;
}
export interface Fix {
  id: string;
  kind: string;
  target: string;
  params: Record<string, Json>;
  title: string;
  impact: string;
  cli: string;
  terraform: string;
}
export interface EdgeDetail extends GraphEdge {
  permissions: string[];
  prerequisites: string[];
  conditions: string[];
  evidence: { text: string; asset_id: string | null; detail: Record<string, Json> }[];
  fixes: Fix[];
  reference: string;
}
export interface PathStep {
  position: number;
  edge: EdgeDetail;
  source: GraphNode;
  target: GraphNode;
  alternatives: EdgeDetail[];
}
export interface PathDetail extends Omit<PathBrief, "steps"> {
  steps: PathStep[];
  permissions: string[];
  conditions: string[];
  prerequisites: string[];
  fixes: Fix[];
  risk_breakdown: Risk;
  remediation_id: number | null;
  disclaimer: string;
}
export interface PathGraph {
  nodes: GraphNode[];
  edges: (GraphEdge & { paths: string[] })[];
  paths: (PathBrief & { edges: string[] })[];
  total_paths: number;
}
export interface PathList extends Page<PathBrief> {
  starts: { id: string; label: string }[];
  targets: { id: string; label: string }[];
  search: SearchState;
  implied: number;
  disclaimer: string;
}
export interface Asset {
  asset_id: string;
  type: string;
  name: string;
  account_id: string;
  region: string;
  tags: Record<string, string>;
  risk: number;
  severity: Severity;
  sensitivity: Level;
  sensitivity_source: string;
  environment: string;
  path_count: number;
  unknown_fields: string[];
}
export interface Override {
  asset_id: string;
  sensitivity: Level | null;
  criticality: Level | null;
  note: string;
  updated_by: string;
  updated_at: string;
}
export interface AssetDetail extends Asset {
  config: Record<string, Json>;
  unknown: Record<string, string>;
  risk_breakdown: Risk | null;
  override: Override | null;
  findings: Finding[];
  external_findings: ExternalFinding[];
  paths: PathBrief[];
  versions: { scan_id: number; label: string; collected_at: string; version: number }[];
}
export interface Finding {
  fingerprint: string;
  check_id: string;
  title: string;
  asset_id: string;
  account_id: string;
  region: string;
  status: "pass" | "fail" | "unknown";
  severity: Severity;
  risk: number;
  message: string;
}
export interface FindingDetail extends Finding {
  evidence: Record<string, Json>;
  check: Record<string, Json> | null;
  risk_breakdown: Risk | null;
  external_findings: ExternalFinding[];
  remediation_id: number | null;
}
export interface ExternalFinding {
  id: number;
  source: string;
  source_version: string;
  check_id: string;
  title: string;
  status: string;
  severity: Severity;
  account_id: string;
  region: string;
  resource_id: string;
  message: string;
  remediation: string;
  reference: string;
  muted: boolean;
  synthetic: boolean;
  imported_at: string;
  imported_by: string;
  scan_id: number | null;
  asset_id: string | null;
  native_check: string | null;
  relation: string;
  raises_risk: boolean;
}
export interface Gap {
  account_id: string;
  region: string;
  service: string;
  operation: string;
  code: string;
  message: string;
  asset_types: string[];
  asset_id: string | null;
  field: string | null;
}
export interface Technique {
  id: string;
  name: string;
  permissions: string[];
  prerequisites: string;
  assumption: string;
  reference: string;
}
export interface Blocked {
  source: string;
  source_label: string;
  target: string;
  target_label: string;
  type: string;
  control: string;
  control_label: string;
  reason: string;
}
export interface ChokePoint {
  fixes: Fix[];
  broken_paths: string[];
  edges_removed: number;
  remaining_paths: number;
  closed_pairs: number;
  risk_before: number;
  risk_after: number;
  risk_removed: number;
  estimate_held: boolean;
}
export interface ChokePoints {
  ranked: ChokePoint[];
  plan: ChokePoint[];
  candidates: number;
  verified: number;
  complete: boolean;
  path_titles: Record<string, string>;
  total_paths: number;
}
export interface TrendPoint {
  scan_id: number;
  label: string;
  collected_at: string;
  path_risk: number;
  paths: number;
  failing: number;
  assets: number;
  gaps: number;
}
export interface Overview {
  scan: Scan & { summary: Summary };
  top_paths: PathBrief[];
  top_assets: Asset[];
  top_findings: Finding[];
  best_fix: ChokePoint | null;
  remediation: Record<string, number>;
  previous_scan_id: number | null;
  trend: TrendPoint[];
  disclaimer: string;
}
export interface RemediationItem {
  id: number;
  scope: string;
  kind: "finding" | "path";
  key: string;
  title: string;
  severity: Severity;
  risk: number;
  status: "open" | "in_progress" | "accepted_risk" | "fixed";
  assignee: string;
  accepted_until: string | null;
  confirmed_scan_id: number | null;
  confirmed_at: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  awaiting_confirmation: boolean;
  acceptance_expired: boolean;
  events?: { at: string; actor: string; status: string; note: string }[];
}
export interface Decision {
  outcome: "allow" | "conditional" | "explicit_deny" | "implicit_deny";
  reason: string;
  layers: { name: string; result: string; note: string }[];
  statements: {
    layer: string;
    policy: string;
    policy_arn: string | null;
    statement: string;
    effect: string;
    result: string;
    conditions: { text: string; result: string; note: string }[];
    notes: string[];
  }[];
  requirements: string[];
}
export interface IamAnswer {
  principal: string;
  principal_name: string;
  principal_kind: string;
  account_id: string | null;
  resource: string;
  decision: Decision;
}
export interface System {
  version: string;
  environment: string;
  live_scans: boolean;
  providers: Record<string, boolean>;
  prowler_installed: boolean;
  max_upload_mb: number;
  demo_snapshots: { name: string; label: string }[];
  disclaimer: string;
}
export interface CloudAccount {
  id: number;
  provider: "aws" | "azure" | "gcp";
  reference: string;
  name: string;
  environment: string;
  profile: string | null;
  role_arn: string | null;
  regions: string[];
  has_external_id: boolean;
}
export interface User {
  id: number;
  username: string;
  role: Role;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}
export interface AuditEvent {
  id: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  outcome: string;
  client: string;
  request_id: string;
  details: Record<string, Json>;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly requestId: string,
    readonly details: unknown,
  ) {
    super(message);
  }
}

export type Params = Record<string, string | number | boolean | null | undefined>;

export function url(path: string, params: Params = {}): string {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") query.set(name, String(value));
  }
  const text = query.toString();
  return `/api/v1${path}${text ? `?${text}` : ""}`;
}

let csrf = "";
let onExpired: () => void = () => undefined;

export function setCsrf(token: string): void {
  csrf = token;
}
/** Called when a request finds the session gone, so that the login page can appear. */
export function setExpiredHandler(handler: () => void): void {
  onExpired = handler;
}

function describe(details: unknown): string {
  if (!Array.isArray(details)) return "";
  return details
    .map((d: { field?: string; message?: string }) => `${d.field ? `${d.field}: ` : ""}${d.message ?? ""}`)
    .join("; ");
}

export async function request<T>(method: string, path: string, options: { params?: Params; body?: unknown; keepalive?: boolean } = {}): Promise<T> {
  const form = options.body instanceof FormData;
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-CSRF-Token"] = csrf;
  if (options.body !== undefined && !form) headers["Content-Type"] = "application/json";
  let response: Response;
  try {
    response = await fetch(url(path, options.params), {
      method,
      headers,
      credentials: "same-origin",
      keepalive: options.keepalive ?? false,
      body: options.body === undefined ? undefined : form ? (options.body as FormData) : JSON.stringify(options.body),
    });
  } catch {
    throw new ApiError(0, "network", "The server cannot be reached.", "", null);
  }
  if (response.status === 204) return undefined as T;
  const data: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const error = (data as { error?: { code: string; message: string; details: unknown; request_id: string } } | null)?.error;
    if (response.status === 401 && path !== "/auth/login") onExpired();
    const extra = describe(error?.details);
    throw new ApiError(
      response.status,
      error?.code ?? "http_error",
      (error?.message ?? `The server answered with status ${response.status}.`) + (extra ? ` ${extra}` : ""),
      error?.request_id ?? "",
      error?.details,
    );
  }
  return data as T;
}
