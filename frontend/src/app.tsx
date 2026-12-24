import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Navigate, NavLink, Outlet, Route, Routes, useLocation, useNavigate, useParams } from "react-router";
import type { Role, Scan } from "./api";
import { Empty, ErrorBox, Loading } from "./components/ui";
import { type AnalysedScan, ScanContext, useApi, useScans } from "./hooks";
import { date, sentence } from "./lib/format";
import { AccountsPage } from "./pages/accounts";
import { AuditPage, UsersPage } from "./pages/admin";
import { ChokePointsPage, WhatIfPage } from "./pages/choke";
import { CoveragePage } from "./pages/coverage";
import { FindingsPage } from "./pages/findings";
import { HistoryPage } from "./pages/history";
import { IamPage } from "./pages/iam";
import { ImportsPage } from "./pages/imports";
import { InventoryPage } from "./pages/inventory";
import { LoginPage, PasswordPage } from "./pages/login";
import { OverviewPage } from "./pages/overview";
import { PathsPage } from "./pages/paths";
import { RemediationPage } from "./pages/remediation";
import { ReportsPage } from "./pages/reports";
import { RiskPage } from "./pages/risk";
import { ScansPage } from "./pages/scans";
import { useSession } from "./session";

const POSTURE = [
  ["overview", "Overview"],
  ["paths", "Attack paths"],
  ["choke-points", "Choke points"],
  ["what-if", "What-if"],
  ["risk", "Risk"],
  ["findings", "Findings"],
  ["inventory", "Inventory"],
  ["iam", "IAM explorer"],
  ["coverage", "Coverage"],
] as const;
const FOLLOW = [
  ["history", "History"],
  ["reports", "Reports"],
] as const;

type Theme = "light" | "dark";
function initialTheme(): Theme {
  const stored = localStorage.getItem("theme");
  if (stored === "light" || stored === "dark") return stored;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(initialTheme);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);
  return [
    theme,
    () => {
      const next = theme === "dark" ? "light" : "dark";
      localStorage.setItem("theme", next);
      setTheme(next);
    },
  ];
}

function Frame() {
  const { user, logout, can } = useSession();
  const scans = useScans();
  const { scanId } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const client = useQueryClient();
  const main = useRef<HTMLElement>(null);
  const [theme, toggleTheme] = useTheme();
  const [logoutError, setLogoutError] = useState<unknown>(null);
  const usable = (scans.data?.items ?? []).filter((s) => s.analysis_version > 0);
  const [remembered, setRemembered] = useState("");
  const current = scanId ?? (usable.some((s) => String(s.id) === remembered) ? remembered : String(scans.data?.latest_id ?? ""));

  useEffect(() => {
    if (scanId) setRemembered(scanId);
  }, [scanId]);

  // Moving to another page puts the focus at the start of its content.
  useEffect(() => {
    main.current?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }, [location.pathname]);

  // Finished scans change the figures on every page.
  const versions = usable.map((s) => `${s.id}.${s.analysis_version}`).join();
  useEffect(() => {
    void client.invalidateQueries({ predicate: (query) => query.queryKey[0] !== "/scans" });
  }, [versions, client]);

  const choose = (id: string) => {
    const page = location.pathname.match(/^\/scan\/\d+\/([a-z-]+)/)?.[1] ?? "overview";
    void navigate(`/scan/${id}/${page}`);
  };
  const scanLinks = (links: readonly (readonly [string, string])[]) =>
    current &&
    links.map(([path, label]) => (
      <NavLink key={path} to={`/scan/${current}/${path}`}>
        {label}
      </NavLink>
    ));

  return (
    <div className="app">
      <a className="button skip" href="#content">
        Skip to content
      </a>
      <div className="side-bar">
        <div className="brand">
          <img src="/assets/icon.svg" alt="" />
          Cloud Security Posture
        </div>
        <nav aria-label="Main">
          {current && <h2>Posture</h2>}
          {scanLinks(POSTURE)}
          <h2>Follow up</h2>
          <NavLink to="/remediation">Remediation</NavLink>
          {scanLinks(FOLLOW)}
          <h2>Data</h2>
          <NavLink to="/scans">Scans</NavLink>
          <NavLink to="/imports">Scanner imports</NavLink>
          <NavLink to="/accounts">Cloud accounts</NavLink>
          {can("admin") && (
            <>
              <h2>Administration</h2>
              <NavLink to="/users">Users</NavLink>
              <NavLink to="/audit">Audit log</NavLink>
            </>
          )}
        </nav>
      </div>
      <div>
        <div className="top-bar">
          {usable.length > 0 && (
            <label>
              Scan
              <select value={scanId ?? ""} onChange={(e) => choose(e.target.value)}>
                {!scanId && <option value="">Choose a scan</option>}
                {usable.map((s) => (
                  <option key={s.id} value={s.id}>
                    #{s.id} {s.label}, {date(s.collected_at)}
                    {s.synthetic ? " (synthetic)" : ""}
                  </option>
                ))}
              </select>
            </label>
          )}
          <span className="spacer" />
          <button type="button" onClick={toggleTheme}>
            {theme === "dark" ? "Light" : "Dark"} theme
          </button>
          <span className="user">
            {user?.username} ({user?.role})
          </span>
          <NavLink to="/password">Password</NavLink>
          <button type="button" onClick={() => logout().catch(setLogoutError)}>
            Log out
          </button>
        </div>
        <main id="content" ref={main} tabIndex={-1}>
          {logoutError !== null && <ErrorBox error={logoutError} />}
          <Outlet />
        </main>
      </div>
    </div>
  );
}

/** Pages about one scan. */
function ScanFrame() {
  const { scanId } = useParams();
  const scans = useScans();
  const listed = scans.data?.items.find((s) => String(s.id) === scanId);
  // The list holds the newest scans only; an older one is asked for by itself.
  const older = useApi<Scan>(`/scans/${scanId}`, {}, { enabled: scans.data !== undefined && !listed });
  if (scans.error) return <ErrorBox error={scans.error} retry={() => void scans.refetch()} />;
  const scan = listed ?? (older.error ? undefined : older.data);
  if (!scans.data || (!scan && !older.error)) return <Loading what="scans" />;
  if (!scan) {
    return (
      <Empty title="There is no such scan">
        It may have been deleted. <NavLink to="/scans">Go to the scans</NavLink>
      </Empty>
    );
  }
  if (scan.analysis_version === 0) {
    return (
      <Empty title={`This scan has no results: ${sentence(scan.status)}`}>
        {scan.error || scan.progress || "It has not been analysed yet."} <NavLink to="/scans">Go to the scans</NavLink>
      </Empty>
    );
  }
  return (
    <ScanContext.Provider value={scan as AnalysedScan}>
      {scan.synthetic && (
        <p className="notice warn">
          <strong>Synthetic data.</strong> This scan describes a fictional organisation, not a real account.
        </p>
      )}
      {["pending", "running"].includes(scan.analysis_status) && (
        <p className="notice" role="status">
          The analysis is being repeated with your changes. The figures below are from the previous one.
        </p>
      )}
      {scan.analysis_status === "failed" && <ErrorBox error={new Error(`The last analysis failed: ${scan.error}`)} />}
      <Outlet key={scan.id} />
    </ScanContext.Provider>
  );
}

function Start() {
  const scans = useScans();
  if (scans.error) return <ErrorBox error={scans.error} retry={() => void scans.refetch()} />;
  if (!scans.data) return <Loading what="scans" />;
  return <Navigate replace to={scans.data.latest_id ? `/scan/${scans.data.latest_id}/overview` : "/scans"} />;
}

function Need({ role, children }: { role: Role; children: React.ReactNode }) {
  const { can } = useSession();
  return can(role) ? children : <Empty title={`This page needs the ${role} role`} />;
}

export function App() {
  const { user, loading } = useSession();
  useEffect(() => {
    document.documentElement.dataset.theme = initialTheme();
  }, []);
  if (loading) return <Loading what="your session" />;
  if (!user) return <LoginPage />;
  return (
    <Routes>
      <Route element={<Frame />}>
        <Route index element={<Start />} />
        <Route path="scan/:scanId" element={<ScanFrame />}>
          <Route index element={<Navigate replace to="overview" />} />
          <Route path="overview" element={<OverviewPage />} />
          <Route path="paths" element={<PathsPage />} />
          <Route path="choke-points" element={<ChokePointsPage />} />
          <Route path="what-if" element={<WhatIfPage />} />
          <Route path="risk" element={<RiskPage />} />
          <Route path="findings" element={<FindingsPage />} />
          <Route path="inventory" element={<InventoryPage />} />
          <Route path="iam" element={<IamPage />} />
          <Route path="coverage" element={<CoveragePage />} />
          <Route path="history" element={<HistoryPage />} />
          <Route path="reports" element={<ReportsPage />} />
        </Route>
        <Route path="remediation" element={<RemediationPage />} />
        <Route path="scans" element={<ScansPage />} />
        <Route path="imports" element={<ImportsPage />} />
        <Route path="accounts" element={<AccountsPage />} />
        <Route path="password" element={<PasswordPage />} />
        <Route path="users" element={<Need role="admin"><UsersPage /></Need>} />
        <Route path="audit" element={<Need role="admin"><AuditPage /></Need>} />
        <Route path="*" element={<Empty title="There is no such page"><NavLink to="/">Go to the overview</NavLink></Empty>} />
      </Route>
    </Routes>
  );
}
