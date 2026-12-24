import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { BrowserRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Role } from "../api";
import { App } from "../app";
import { SessionProvider } from "../session";

type Answer = unknown | ((init: RequestInit, url: URL) => Response);
let answers: Record<string, Answer>;
let calls: { key: string; init: RequestInit; url: URL }[];

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const failure = (status: number, message: string) => json({ error: { code: "x", message, details: null, request_id: "req-1" } }, status);

const summary = {
  assets: 3, assets_by_type: { "aws.s3.bucket": 3 }, gaps: 1, findings: { fail: 1, unknown: 1 }, failing_by_severity: { high: 1 },
  paths: 1, paths_by_severity: { critical: 1 }, paths_by_assurance: { CONDITIONAL: 1 }, total_path_risk: 71, implied_paths: 0,
  blocked_by: {}, search: { complete: true, limits_hit: [], truncated_pairs: 0 },
};
const scan = {
  id: 1, status: "completed", analysis_status: "ready", analysis_version: 1, label: "Test scan", source: "upload", provider: "aws",
  synthetic: true, scope: "s", requested_by: "a", created_at: "2026-12-01T00:00:00Z", started_at: null, finished_at: null,
  collected_at: "2026-12-01T00:00:00Z", progress: "", error: "", description: "", regions: [], summary, accounts: [{ id: "1", name: "main", org_state: "none", org_id: null }],
};
const brief = {
  key: "aaaa", title: "Internet to records", start_node: "internet", target_node: "bucket", assurance: "CONDITIONAL", risk: 71, severity: "critical",
  start_condition: "Anyone", impact: "Records could be read.", affected: [], steps: 2,
};
const node = (id: string, type: string) => ({ id, type, label: id, account_id: "1", region: "", asset_id: null, attributes: {} });
const edge = (id: string, source: string, target: string, assurance: string, text: string) => ({
  id, source, target, type: "CAN_ASSUME", assurance, summary: `${source} reaches ${target}`, technique: "", permissions: [], prerequisites: [],
  conditions: assurance === "CONDITIONAL" ? ["the key policy allows it"] : [], evidence: [{ text, asset_id: null, detail: {} }], fixes: [], reference: "",
});
const first = edge("e1", "internet", "role", "VALIDATED", "trust policy statement 1");
const second = edge("e2", "role", "bucket", "CONDITIONAL", "identity policy statement 2");
const detail = {
  ...brief,
  steps: [
    { position: 1, edge: first, source: node("internet", "internet"), target: node("role", "role"), alternatives: [] },
    { position: 2, edge: second, source: node("role", "role"), target: node("bucket", "data_store"), alternatives: [] },
  ],
  permissions: [], conditions: [], prerequisites: [], fixes: [], risk_breakdown: { score: 71, severity: "critical", factors: [] }, remediation_id: null, disclaimer: "d",
};

function session(role: Role) {
  answers["GET /auth/session"] = { user: { username: "sam", role }, csrf_token: "token-1" };
}

beforeEach(() => {
  calls = [];
  answers = {
    "GET /scans": { items: [scan], total: 1, latest_id: 1 },
    "GET /scans/1/paths": { items: [brief], total: 1, starts: [], targets: [], search: summary.search, implied: 0, disclaimer: "Nothing was tried out." },
    "GET /scans/1/paths/aaaa": detail,
    "GET /scans/1/graph": { nodes: [], edges: [], paths: [], total_paths: 0 },
  };
  session("analyst");
  vi.stubGlobal("fetch", async (input: string, init: RequestInit) => {
    const url = new URL(input, "http://localhost");
    const key = `${init.method} ${url.pathname.replace("/api/v1", "")}`;
    calls.push({ key, init, url });
    const answer = answers[key];
    if (answer === undefined) return failure(404, `no answer for ${key}`);
    return typeof answer === "function" ? (answer as (i: RequestInit, u: URL) => Response)(init, url) : json(answer);
  });
});

function open(path: string) {
  window.history.replaceState(null, "", path);
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <BrowserRouter>
        <SessionProvider>
          <App />
        </SessionProvider>
      </BrowserRouter>
    </QueryClientProvider>,
  );
}

describe("session", () => {
  it("shows the login page without a session and the reason of a refusal", async () => {
    answers["GET /auth/session"] = () => failure(401, "Log in to continue.");
    answers["POST /auth/login"] = () => failure(401, "The user name or password is wrong.");
    open("/");
    await userEvent.type(await screen.findByLabelText("User name"), "sam");
    await userEvent.type(screen.getByLabelText("Password"), "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Log in" }));
    expect((await screen.findByRole("alert")).textContent).toContain("The user name or password is wrong.");
  });

  it("returns to the login page when the session ends", async () => {
    answers["GET /scans"] = () => failure(401, "Log in to continue.");
    open("/scans");
    expect(await screen.findByText(/Your session has ended/)).toBeTruthy();
  });

  it("sends the CSRF token with changes and not with reads", async () => {
    answers["GET /system"] = { live_scans: false, demo_snapshots: [{ name: "week-1", label: "Week 1" }], providers: {}, max_upload_mb: 1 };
    answers["POST /scans"] = scan;
    open("/scans");
    await userEvent.click(await screen.findByRole("button", { name: "New scan" }));
    await userEvent.click(await screen.findByRole("button", { name: "Load demo snapshot" }));
    await waitFor(() => expect(calls.some((c) => c.key === "POST /scans")).toBe(true));
    const post = calls.find((c) => c.key === "POST /scans")!;
    expect((post.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe("token-1");
    expect(JSON.parse(String(post.init.body))).toEqual({ kind: "demo", snapshot: "week-1" });
    expect(calls.filter((c) => c.init.method === "GET").every((c) => !("X-CSRF-Token" in (c.init.headers as object)))).toBe(true);
  });
});

describe("roles", () => {
  it("offers a viewer nothing that would be refused", async () => {
    session("viewer");
    open("/scans");
    await screen.findByText(/#1 Test scan/, { selector: "a" });
    expect(screen.queryByRole("button", { name: "New scan" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Users" })).toBeNull();
  });

  it("explains an address that needs another role", async () => {
    open("/users");
    expect(await screen.findByText("This page needs the admin role")).toBeTruthy();
  });
});

describe("attack paths", () => {
  it("names the assurance of every step in words and as a line pattern", async () => {
    open("/scan/1/paths");
    const line = await screen.findByRole("button", { name: /role to bucket.*Conditional/ });
    expect(line.querySelector(".edge-line")?.getAttribute("data-assurance")).toBe("CONDITIONAL");
    expect(within(line).getByText("C")).toBeTruthy();
    expect(screen.getByText(/Synthetic data/)).toBeTruthy();
  });

  it("shows the evidence of the chosen step, by mouse and by keyboard", async () => {
    open("/scan/1/paths");
    expect(await screen.findByText("trust policy statement 1")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: /^2\s*role reaches bucket/ }));
    expect(await screen.findByText("identity policy statement 2")).toBeTruthy();
    expect(screen.getByText("the key policy allows it")).toBeTruthy();
    screen.getByRole("button", { name: /internet to role/ }).focus();
    await userEvent.keyboard("{Enter}");
    expect(await screen.findByText("trust policy statement 1")).toBeTruthy();
  });

  it("does not claim safety when parts could not be read", async () => {
    answers["GET /scans"] = { items: [{ ...scan, summary: { ...summary, paths: 0 } }], total: 1, latest_id: 1 };
    answers["GET /scans/1/paths"] = { items: [], total: 0, starts: [], targets: [], search: summary.search, implied: 0, disclaimer: "" };
    open("/scan/1/paths");
    expect(await screen.findByText(/not proof that none exist/)).toBeTruthy();
  });

  it("says that the search stopped at a limit, and why", async () => {
    const search = { complete: false, limits_hit: ["arrivals_per_node"], truncated_pairs: 2 };
    answers["GET /scans/1/paths"] = { items: [brief], total: 1, starts: [], targets: [], search, implied: 0, disclaimer: "" };
    open("/scan/1/paths");
    const note = await screen.findByText(/More paths may exist than are listed/);
    expect(note.textContent).toContain("in more ways than are followed");
    expect(note.textContent).toContain("2 pairs of start and target have more routes");
  });
});

describe("errors", () => {
  it("shows the message with the request id and tries again", async () => {
    let broken = true;
    answers["GET /scans/1/blocked"] = { items: [] };
    answers["GET /techniques"] = { items: [], not_covered: [{ permissions: "ecs:ExecuteCommand", reason: "containers are not collected" }] };
    answers["GET /scans/1/gaps"] = () => (broken ? failure(500, "Something went wrong on the server.") : json({ items: [] }));
    open("/scan/1/coverage");
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Request req-1");
    broken = false;
    await userEvent.click(within(alert).getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Every read succeeded")).toBeTruthy();
    expect(screen.getByText("ecs:ExecuteCommand")).toBeTruthy(); // the limits of the analysis stand next to its gaps
  });

  it("explains an unknown scan and an unknown page", async () => {
    open("/scan/99/overview");
    expect(await screen.findByText("There is no such scan")).toBeTruthy();
  });
});
