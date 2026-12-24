import { useState } from "react";
import type { Decision, IamAnswer } from "../api";
import { useAccountNames } from "../components/lists";
import { Empty, ErrorBox, Field, PageTitle, Panel, Query, Select, Tag } from "../components/ui";
import { useFilters, useScan, useScanApi } from "../hooks";
import { plural, sentence } from "../lib/format";

const OUTCOME: Record<Decision["outcome"], { mark: string; label: string }> = {
  allow: { mark: "✓", label: "Allowed" },
  conditional: { mark: "?", label: "Depends on a condition" },
  explicit_deny: { mark: "✕", label: "Explicitly denied" },
  implicit_deny: { mark: "✕", label: "Not allowed" },
};
const ACTIONS = ["s3:GetObject", "s3:PutObject", "secretsmanager:GetSecretValue", "ssm:GetParameter", "sts:AssumeRole", "iam:PassRole", "iam:CreatePolicyVersion", "lambda:UpdateFunctionCode", "ssm:SendCommand", "kms:Decrypt"];

export function IamPage() {
  const scan = useScan();
  const [get, set] = useFilters();
  const principals = useScanApi<{ items: { id: string; name: string; type: string; account_id: string }[] }>("/iam/principals");
  const accounts = useAccountNames();
  const [action, setAction] = useState(get("action"));
  const [resource, setResource] = useState(get("resource"));
  const [principal, setPrincipal] = useState(get("principal"));
  const asked = get("action") !== "" && get("resource") !== "";
  if (scan.provider !== "aws") return <Empty title="The IAM explorer works on AWS scans only" />;
  return (
    <>
      <PageTitle title="IAM explorer">
        Who can do what on which resource, and which policy statements decide it. Service and resource control policies, permissions boundaries, resource policies and conditions are taken into account.
      </PageTitle>
      <Panel>
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            set({ action: action.trim(), resource: resource.trim(), principal });
          }}
        >
          <div className="row">
            <Select
              label="Who"
              value={principal}
              all="Everyone: who can do this?"
              options={(principals.data?.items ?? []).map((p) => ({ value: p.id, label: p.account_id ? `${p.name} (${accounts[p.account_id] ?? p.account_id})` : p.name }))}
              onChange={setPrincipal}
            />
            <Field label="Action">
              <input required list="actions" value={action} placeholder="s3:GetObject" maxLength={200} onChange={(e) => setAction(e.target.value)} />
              <datalist id="actions">
                {ACTIONS.map((a) => (
                  <option key={a} value={a} />
                ))}
              </datalist>
            </Field>
            <Field label="Resource">
              <input required value={resource} placeholder="arn:aws:s3:::bucket or *" maxLength={2048} onChange={(e) => setResource(e.target.value)} />
            </Field>
            <button type="submit" className="primary">
              Evaluate
            </button>
          </div>
        </form>
        {principals.error && <ErrorBox error={principals.error} />}
      </Panel>
      {!asked ? (
        <Empty title="Ask a question">Enter an action and a resource ARN. Resource ARNs are shown in the inventory.</Empty>
      ) : get("principal") ? (
        <One principal={get("principal")} action={get("action")} resource={get("resource")} />
      ) : (
        <Everyone action={get("action")} resource={get("resource")} />
      )}
    </>
  );
}

function One(params: { principal: string; action: string; resource: string }) {
  const query = useScanApi<IamAnswer & { assumptions: string[] }>("/iam/check", params);
  return (
    <Query query={query} what="the decision">
      {(answer) => (
        <Panel title={`${answer.principal_name}: ${params.action} on ${answer.resource}`}>
          <Explanation decision={answer.decision} />
          <Assumptions items={answer.assumptions} />
        </Panel>
      )}
    </Query>
  );
}

function Everyone(params: { action: string; resource: string }) {
  const query = useScanApi<{ items: IamAnswer[]; evaluated: number; not_allowed: number; assumptions: string[] }>("/iam/who-can", params);
  return (
    <Query query={query} what="all decisions">
      {(data) => {
        const open = data.items.filter((a) => !a.decision.outcome.endsWith("deny"));
        const denied = data.items.filter((a) => a.decision.outcome.endsWith("deny"));
        return (
        <Panel title={`Who can call ${params.action} on ${params.resource}`} note={`${plural(data.evaluated, "principal")} evaluated, ${open.length} can or may be able to`}>
          {open.length === 0 && <Empty title="Nobody in this scan can do this" />}
          <Answers items={open} />
          {denied.length > 0 && (
            <details>
              <summary>{plural(denied.length, "principal")} explicitly denied</summary>
              <Answers items={denied} />
            </details>
          )}
          {data.not_allowed > 0 && <p className="muted">{plural(data.not_allowed, "principal")} without any policy that allows it.</p>}
          <Assumptions items={data.assumptions} />
        </Panel>
        );
      }}
    </Query>
  );
}

function Answers({ items }: { items: IamAnswer[] }) {
  const accounts = useAccountNames();
  const [get] = useFilters();
  return (
          <ul className="list">
            {items.map((answer) => (
              <li key={answer.principal}>
                <details>
                  <summary>
                    {answer.principal_name} <Outcome value={answer.decision.outcome} />
                  </summary>
                  <Explanation decision={answer.decision} />
                </details>
                <small>
                  {sentence(answer.principal_kind)}
                  {answer.account_id && ` in ${accounts[answer.account_id] ?? answer.account_id}`}
                  {answer.resource !== get("resource") && `, on ${answer.resource}`}
                </small>
              </li>
            ))}
          </ul>
  );
}

function Outcome({ value }: { value: Decision["outcome"] }) {
  return (
    <span className="status" data-status={value === "allow" ? "allow" : value.endsWith("deny") ? "fail" : "unknown"}>
      <span aria-hidden="true">{OUTCOME[value].mark}</span> {OUTCOME[value].label}
    </span>
  );
}

const LAYER: Record<string, string> = { true: "allows", false: "does not allow", unknown: "could not be determined" };

function Explanation({ decision }: { decision: Decision }) {
  return (
    <div className="stack">
      <p>
        <Outcome value={decision.outcome} />: {decision.reason}
      </p>
      {decision.requirements.length > 0 && (
        <div>
          <h3>Holds only if</h3>
          <ul className="bullets">
            {decision.requirements.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </div>
      )}
      <div className="tags">
        {decision.layers.map((layer) => (
          <Tag key={layer.name} title={layer.note}>
            {sentence(layer.name)} {LAYER[layer.result] ?? layer.result}
          </Tag>
        ))}
      </div>
      {decision.statements.length > 0 && (
        <div className="table">
          <table>
            <thead>
              <tr>
                <th scope="col">Effect</th>
                <th scope="col">Policy and statement</th>
                <th scope="col">Layer</th>
                <th scope="col">Conditions</th>
              </tr>
            </thead>
            <tbody>
              {decision.statements.map((s, i) => (
                <tr key={i}>
                  <td>{s.effect}</td>
                  <td>
                    {s.policy}, {s.statement}
                    {s.policy_arn && <small>{s.policy_arn}</small>}
                    {s.notes.map((n) => (
                      <small key={n}>{n}</small>
                    ))}
                  </td>
                  <td>{sentence(s.layer)}</td>
                  <td>
                    {s.conditions.length ? (
                      <ul className="bullets">
                        {s.conditions.map((c) => (
                          <li key={c.text}>
                            <code>{c.text}</code>: {c.result === "true" ? "holds" : c.result === "false" ? "does not hold" : "unknown"}
                            {c.note && ` (${c.note})`}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      "none"
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function Assumptions({ items }: { items: string[] }) {
  return (
    <details>
      <summary>Assumptions about the request</summary>
      <ul className="bullets">
        {items.map((a) => (
          <li key={a}>{a}</li>
        ))}
      </ul>
    </details>
  );
}
