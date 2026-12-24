import { useState } from "react";
import { type CloudAccount, type Json, request } from "../api";
import { Code, Dialog, Empty, Field, Form, PageTitle, Panel, Query, Select, Tag } from "../components/ui";
import { useApi, useChange } from "../hooks";
import { useSession } from "../session";

const PROVIDERS = [
  { value: "aws", label: "AWS account" },
  { value: "azure", label: "Azure subscription" },
  { value: "gcp", label: "Google Cloud project" },
];

export function AccountsPage() {
  const { can } = useSession();
  const query = useApi<{ items: CloudAccount[] }>("/accounts");
  const policy = useApi<Record<string, Json>>("/accounts/scanner-policy");
  const [open, setOpen] = useState<null | "new" | { edit: CloudAccount } | { remove: CloudAccount }>(null);
  return (
    <>
      <PageTitle
        title="Cloud accounts"
        actions={
          can("admin") && (
            <button type="button" className="primary" onClick={() => setOpen("new")}>
              Add account
            </button>
          )
        }
      >
        Accounts that a scan can read. No keys are stored here: the server uses a named profile, a role to assume, or the credentials of its own environment.
      </PageTitle>
      <Panel>
        <Query query={query} what="cloud accounts">
          {(data) =>
            data.items.length ? (
              <div className="table">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Account</th>
                      <th scope="col">Access</th>
                      <th scope="col">Regions</th>
                      <th scope="col">Environment</th>
                      <th scope="col">
                        <span className="sr">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((a) => (
                      <tr key={a.id}>
                        <td>
                          {a.name}
                          <small>
                            {a.provider} {a.reference}
                          </small>
                        </td>
                        <td>
                          {a.role_arn ?? (a.profile ? `Profile ${a.profile}` : "Default credentials of the server")}
                          {a.role_arn && a.profile && <small>through profile {a.profile}</small>} {a.has_external_id && <Tag>external ID set</Tag>}
                        </td>
                        <td>{a.regions.join(", ") || (a.provider === "aws" ? "all enabled" : "all")}</td>
                        <td>{a.environment}</td>
                        <td>
                          {can("admin") && (
                            <div className="actions">
                              <button type="button" onClick={() => setOpen({ edit: a })}>
                                Edit
                              </button>
                              <button type="button" className="danger" onClick={() => setOpen({ remove: a })}>
                                Remove
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty title="No cloud accounts are configured">The demo snapshots work without one.</Empty>
            )
          }
        </Query>
      </Panel>
      <Panel title="Policy for the scanner role" note="Read actions only. The collector also refuses every other call before it leaves the server.">
        <Query query={policy} what="the policy">
          {(data) => <Code label="IAM policy">{JSON.stringify(data, null, 2)}</Code>}
        </Query>
      </Panel>
      {open === "new" && <AccountDialog onClose={() => setOpen(null)} />}
      {open !== null && typeof open === "object" && "edit" in open && <AccountDialog account={open.edit} onClose={() => setOpen(null)} />}
      {open !== null && typeof open === "object" && "remove" in open && <RemoveDialog account={open.remove} onClose={() => setOpen(null)} />}
    </>
  );
}

function RemoveDialog({ account, onClose }: { account: CloudAccount; onClose: () => void }) {
  const change = useChange(() => request("DELETE", `/accounts/${account.id}`));
  return (
    <Dialog title={`Remove ${account.name}?`} onClose={onClose}>
      <div className="stack">
        <p>Scans that were made stay. New scans can no longer read this account.</p>
        <Form change={change} submit="Remove account" danger onSubmit={() => change.mutate(undefined, { onSuccess: onClose })} />
      </div>
    </Dialog>
  );
}

function AccountDialog({ account, onClose }: { account?: CloudAccount; onClose: () => void }) {
  const [v, setValues] = useState({
    provider: account?.provider ?? "aws",
    reference: account?.reference ?? "",
    name: account?.name ?? "",
    environment: account?.environment ?? "unknown",
    profile: account?.profile ?? "",
    role_arn: account?.role_arn ?? "",
    external_id: "",
    regions: account?.regions.join(", ") ?? "",
  });
  const set = (changes: Partial<typeof v>) => setValues({ ...v, ...changes });
  const aws = v.provider === "aws";
  const change = useChange(() => {
    const body = {
      name: v.name,
      environment: v.environment,
      profile: (aws && v.profile) || null,
      role_arn: (aws && v.role_arn) || null,
      regions: aws ? v.regions.split(/[\s,]+/).filter(Boolean) : [],
      ...(v.external_id ? { external_id: v.external_id } : {}),
    };
    return account ? request("PUT", `/accounts/${account.id}`, { body }) : request("POST", "/accounts", { body: { ...body, provider: v.provider, reference: v.reference } });
  });
  return (
    <Dialog title={account ? `Edit ${account.name}` : "Add account"} onClose={onClose}>
      <Form change={change} submit={account ? "Save" : "Add account"} onSubmit={() => change.mutate(undefined, { onSuccess: onClose })}>
        {!account && (
          <div className="row">
            <Select label="Kind" value={v.provider} options={PROVIDERS} onChange={(provider) => set({ provider: provider as CloudAccount["provider"] })} />
            <Field label={aws ? "Account ID" : v.provider === "azure" ? "Subscription ID" : "Project ID"}>
              <input required value={v.reference} maxLength={64} onChange={(e) => set({ reference: e.target.value.trim() })} />
            </Field>
          </div>
        )}
        <div className="row">
          <Field label="Name">
            <input required value={v.name} maxLength={100} onChange={(e) => set({ name: e.target.value })} />
          </Field>
          <Select label="Environment" value={v.environment} options={["production", "staging", "development", "unknown"]} onChange={(environment) => set({ environment })} />
        </div>
        {aws && (
          <>
            <Field label="Role to assume" hint="Recommended. ARN of the read-only scanner role in this account">
              <input value={v.role_arn} placeholder="arn:aws:iam::123456789012:role/cspm-scanner" onChange={(e) => set({ role_arn: e.target.value.trim() })} />
            </Field>
            <Field label="External ID" hint={account?.has_external_id ? "One is set. Leave this empty to keep it." : "Only if the role's trust policy asks for one"}>
              <input value={v.external_id} autoComplete="off" onChange={(e) => set({ external_id: e.target.value.trim() })} />
            </Field>
            <Field label="Profile" hint="Name of an AWS profile on the server; empty for its default credentials">
              <input value={v.profile} onChange={(e) => set({ profile: e.target.value.trim() })} />
            </Field>
            <Field label="Regions" hint="Separated by commas; empty for all enabled regions">
              <input value={v.regions} placeholder="eu-west-1, us-east-1" onChange={(e) => set({ regions: e.target.value })} />
            </Field>
          </>
        )}
      </Form>
    </Dialog>
  );
}
