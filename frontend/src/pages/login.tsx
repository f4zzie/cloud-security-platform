import { useState } from "react";
import { request } from "../api";
import { Field, Form, PageTitle, Panel } from "../components/ui";
import { useChange } from "../hooks";
import { useSession } from "../session";

export function LoginPage() {
  const { login, error, expired } = useSession();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const change = useChange(() => login(username, password));
  return (
    <main className="login">
      <Panel>
        <div className="brand">
          <img src="/assets/icon.svg" alt="" />
          <h1>Cloud Security Posture</h1>
        </div>
        {expired && !change.error && <p className="notice">Your session has ended. Log in again.</p>}
        {error && <p className="notice warn">{error}</p>}
        <Form change={change} submit="Log in" onSubmit={() => change.mutate(undefined)}>
          <Field label="User name">
            <input name="username" autoComplete="username" required maxLength={64} autoFocus value={username} onChange={(e) => setUsername(e.target.value)} />
          </Field>
          <Field label="Password">
            <input name="password" type="password" autoComplete="current-password" required maxLength={256} value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
        </Form>
      </Panel>
    </main>
  );
}

export function PasswordPage() {
  const empty = { current: "", next: "", repeat: "" };
  const [values, setValues] = useState(empty);
  const change = useChange(() =>
    values.next === values.repeat
      ? request("POST", "/auth/password", { body: { current_password: values.current, new_password: values.next } })
      : Promise.reject(new Error("The two new passwords differ.")),
  );
  const input = (name: keyof typeof empty, label: string, hint?: string) => (
    <Field label={label} hint={hint}>
      <input type="password" autoComplete={name === "current" ? "current-password" : "new-password"} required maxLength={256} value={values[name]} onChange={(e) => setValues({ ...values, [name]: e.target.value })} />
    </Field>
  );
  return (
    <>
      <PageTitle title="Password">Changing the password ends your other sessions.</PageTitle>
      <Panel>
        <Form change={change} submit="Change password" onSubmit={() => change.mutate(undefined, { onSuccess: () => setValues(empty) })}>
          {input("current", "Current password")}
          {input("next", "New password", "At least 12 characters")}
          {input("repeat", "Repeat the new password")}
        </Form>
        {change.isSuccess && <p role="status">The password was changed.</p>}
      </Panel>
    </>
  );
}
