import { useState } from "react";
import { type AuditEvent, type Page, request, type Role, type User } from "../api";
import { Dialog, Empty, Field, Form, PageTitle, Pager, Panel, Query, Search, Select, StatusTag } from "../components/ui";
import { useApi, useChange, useFilters } from "../hooks";
import { dateTime, sentence } from "../lib/format";
import { useSession } from "../session";

const ROLES = [
  { value: "viewer", label: "Viewer: reads everything except users and audit log" },
  { value: "analyst", label: "Analyst: also starts scans, imports and tracks remediation" },
  { value: "admin", label: "Admin: also manages users, accounts and scans" },
];

export function UsersPage() {
  const query = useApi<{ items: User[] }>("/users");
  const { user: me } = useSession();
  const [open, setOpen] = useState<null | "new" | User>(null);
  return (
    <>
      <PageTitle
        title="Users"
        actions={
          <button type="button" className="primary" onClick={() => setOpen("new")}>
            Add user
          </button>
        }
      >
        A change of role, password or status ends the sessions of that user.
      </PageTitle>
      <Panel>
        <Query query={query} what="users">
          {(data) => (
            <div className="table">
              <table>
                <thead>
                  <tr>
                    <th scope="col">User</th>
                    <th scope="col">Role</th>
                    <th scope="col">Status</th>
                    <th scope="col">Last login</th>
                    <th scope="col">
                      <span className="sr">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((u) => (
                    <tr key={u.id}>
                      <td>
                        {u.username}
                        {u.username === me?.username && <small>you</small>}
                      </td>
                      <td>{sentence(u.role)}</td>
                      <td>{u.is_active ? "Active" : "Deactivated"}</td>
                      <td>{dateTime(u.last_login_at)}</td>
                      <td>
                        <button type="button" onClick={() => setOpen(u)}>
                          Edit
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Query>
      </Panel>
      {open && <UserDialog user={open === "new" ? undefined : open} onClose={() => setOpen(null)} />}
    </>
  );
}

function UserDialog({ user, onClose }: { user?: User; onClose: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<string>(user?.role ?? "viewer");
  const [active, setActive] = useState(user?.is_active ?? true);
  const change = useChange(() =>
    user
      ? request("PATCH", `/users/${user.id}`, { body: { role: role as Role, is_active: active, password: password || null } })
      : request("POST", "/users", { body: { username, password, role: role as Role } }),
  );
  return (
    <Dialog title={user ? `Edit ${user.username}` : "Add user"} onClose={onClose}>
      <Form change={change} submit={user ? "Save" : "Add user"} onSubmit={() => change.mutate(undefined, { onSuccess: onClose })}>
        {!user && (
          <Field label="User name">
            <input required value={username} maxLength={64} autoComplete="off" onChange={(e) => setUsername(e.target.value)} />
          </Field>
        )}
        <Select label="Role" value={role} options={ROLES} onChange={setRole} />
        <Field label={user ? "New password" : "Password"} hint={user ? "Leave empty to keep the present one" : "At least 12 characters"}>
          <input type="password" required={!user} value={password} maxLength={256} autoComplete="new-password" onChange={(e) => setPassword(e.target.value)} />
        </Field>
        {user && (
          <label className="check">
            <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} />
            <span>Active</span>
          </label>
        )}
      </Form>
    </Dialog>
  );
}

const LIMIT = 50;

export function AuditPage() {
  const [get, set] = useFilters();
  const offset = Number(get("offset")) || 0;
  const query = useApi<Page<AuditEvent>>("/audit", { q: get("q"), outcome: get("outcome"), limit: LIMIT, offset });
  const change = (values: Record<string, string>) => set({ ...values, offset: "" });
  return (
    <>
      <PageTitle title="Audit log">Logins and every change. Entries can only be added; the database refuses to alter or delete them.</PageTitle>
      <div className="filters">
        <Search label="Search" value={get("q")} placeholder="User, action or object" onChange={(q) => change({ q })} />
        <Select label="Outcome" value={get("outcome")} all="Any" options={["success", "failure", "throttled"]} onChange={(outcome) => change({ outcome })} />
      </div>
      <Panel>
        <Query query={query} what="the audit log">
          {(data) =>
            data.items.length ? (
              <>
                <div className="table">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Time</th>
                        <th scope="col">User</th>
                        <th scope="col">Action</th>
                        <th scope="col">Object</th>
                        <th scope="col">Outcome</th>
                        <th scope="col">Details</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.items.map((e) => (
                        <tr key={e.id}>
                          <td className="nowrap">{dateTime(e.at)}</td>
                          <td>
                            {e.actor}
                            {e.client && <small>{e.client}</small>}
                          </td>
                          <td>
                            <code>{e.action}</code>
                          </td>
                          <td>{e.target || "-"}</td>
                          <td>
                            <StatusTag value={e.outcome} />
                          </td>
                          <td>{Object.keys(e.details).length ? <code>{JSON.stringify(e.details)}</code> : "-"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pager total={data.total} limit={LIMIT} offset={offset} onChange={(o) => set({ offset: String(o || "") })} />
              </>
            ) : (
              <Empty title="No entry matches these filters" />
            )
          }
        </Query>
      </Panel>
    </>
  );
}
