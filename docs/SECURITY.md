# Security

## Scanned accounts

- **Read-only in code.** `collectors/aws/guard.py` holds the complete list of AWS operations the collector may call.
  A botocore hook refuses every other operation before the request is signed, and a second hook checks again before it is
  sent. The only other permitted call is `sts:AssumeRole` for exactly the role that was configured.
- **No secrets or customer data.** `GetSecretValue`, `GetObject`, `GetParameter`, `Decrypt`, instance user data and similar
  reads are on a separate list that must never join the permitted one. Of Lambda variables only the names are stored.
- **Least privilege.** The policy for the scanner role is generated from the same list; a test compares the two.
- **Azure and Google Cloud.** Every request other than `GET` is refused, except Google's `getIamPolicy`, which is a read
  sent as `POST`.
- **No keys.** The database stores profile names, role ARNs and external IDs. External IDs are not returned by the API.
- Paths are derived from configuration. The product contains no code that attempts a step.

**Prowler** is a separate program. If an administrator installed it and a user requests it, it makes its own AWS calls, which the guard
does not see. It is started without a shell, with validated arguments and without the `CSPM_` variables.

## Application

| Risk | Protection |
|---|---|
| Password guessing | Argon2id; limits per user name and per client address; the same answer and effort for unknown users |
| Stolen database | Only an HMAC of each session token is stored |
| Session theft | Cookie is `HttpOnly`, `SameSite=Strict` and `Secure` (except in development); idle and absolute expiry; changing a password or role ends sessions |
| Cross-site requests | `X-CSRF-Token`, bound to the session, on every changing request |
| Missing authorisation | Three roles, checked on the server for each route; a test fails if a route is not in the matrix |
| Injection | SQLAlchemy with bound parameters; React and Jinja escape output; content security policy without inline script; formula characters in CSV are neutralised |
| Hostile uploads | Limits on size and nesting before parsing, strict validation, JSON only; files are not written under a name the client chose |
| Request forgery by the server | No route takes a URL to fetch |
| Leaks in errors and logs | Errors show a request id, not a stack trace; the log holds method, path, status and duration, no bodies or query strings |
| Changed audit log | Database triggers refuse `UPDATE` and `DELETE` |

The container runs as an unprivileged user with a read-only file system and without Linux capabilities.

## What the operator must do

- Use `production`, a random `CSPM_SECRET_KEY`, and a reverse proxy with TLS.
- Protect the database and its backups. They describe the weaknesses of your accounts.
- Give analysts and viewers access on the same basis: every user sees all scanned accounts.
- Set `CSPM_TRUSTED_PROXIES` to the address of the reverse proxy, and let the proxy set `X-Forwarded-For`. Without it all clients
  behind the proxy count as one address, and one of them can use up the failed logins of all. The header is ignored from any other address.

Not included: single sign-on, a second factor, access per account, and encryption of the database by the product.

## Checks

`make audit` runs bandit, pip-audit and npm audit. Results are in [TEST_REPORT](TEST_REPORT.md).
