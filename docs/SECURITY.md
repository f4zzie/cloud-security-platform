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
- **Short sessions.** The session of the scanner role lasts one hour, is renewed only while a scan runs, and exists in memory only. A session that AWS
  or an administrator ends early is not replaced. Error messages are stored without access key ids and without the output of credential programs.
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

The container runs as an unprivileged user with a read-only file system, without Linux capabilities, and with limits on memory, processors and processes.
`make image-test` checks user, file system and capabilities from the inside.

## What the operator must do

- Use `production`, a random `CSPM_SECRET_KEY`, and a reverse proxy with TLS.
- Protect the database and its backups. They describe the weaknesses of your accounts.
- Give analysts and viewers access on the same basis: every user sees all scanned accounts.
- Set `CSPM_TRUSTED_PROXIES` to the address of the reverse proxy, and let the proxy set `X-Forwarded-For`. Without it all clients
  behind the proxy count as one address, and one of them can use up the failed logins of all. The header is ignored from any other address.

Not included: single sign-on, a second factor, access per account, and encryption of the database by the product.

## Checks

`make audit` runs bandit, pip-audit and npm audit; `make secrets` searches the whole git history with gitleaks. Results are in [TEST_REPORT](TEST_REPORT.md).
`.gitleaks.toml` permits two made-up values in three test files and nothing else.

Python and npm packages are installed from lockfiles with hashes. Container images are pinned by digest and GitHub Actions by commit. Dependabot proposes updates that are at least a week
old; nobody but a person merges them. The workflow has read access to the repository and receives no secrets.

## Reporting a flaw

Use *Report a vulnerability* on the Security page of the GitHub repository if it is offered. Otherwise open an issue that asks for a private channel, without details. Never attach a real snapshot.

## Login limits

Every attempt is counted in one atomic database statement **before** the password is checked, so parallel requests
cannot pass a limit together. A refused attempt is not checked, gets status 429 with `Retry-After`, and does not
prolong the wait. Known and unknown names get the same answers.

| Counted per | Free attempts | Longest wait |
|---|---|---|
| Name and address | 5 | 15 minutes |
| Address, all names | 25 | 5 minutes |
| Name, all addresses | 50 | 1 minute |
| Browser that signed in before | 5 | 15 minutes |

The first wait is 30 seconds and doubles with each further failure. A signed cookie marks a browser after a successful
login. It only selects its own counter, so strangers cannot lock out somebody who uses a known browser. It ends after
90 days or with a new password.

What remains: during a distributed attack on one name, its owner may have to wait up to a minute in a *new* browser.
Users who share the address of an attacker wait as well, if their browser is new. `cspm unlock NAME` on the host ends the
waits of a name. IPv6 addresses count per /64 network.
