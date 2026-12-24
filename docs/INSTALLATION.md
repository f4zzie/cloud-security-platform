# Installation

## Requirements

- Python 3.12 (uv downloads it if it is missing) and [uv](https://docs.astral.sh/uv/)
- Node.js 22.12 or newer, to build the user interface
- PostgreSQL 14 or newer for shared use; tested with 18. SQLite needs nothing.

Run all commands in the directory that contains `pyproject.toml`.

## Local demo with SQLite

```sh
uv sync --frozen
npm --prefix frontend ci
npm --prefix frontend run build
export CSPM_ENVIRONMENT=development
uv run cspm migrate
uv run cspm create-admin admin
uv run cspm seed-demo
uv run cspm serve
```

Open <http://127.0.0.1:8102> and log in. The database is `data/cspm.db`. `create-admin admin --generate`
prints a random password instead of asking. In a script, the password can come from standard input.

`development` uses a fixed session secret and allows the cookie over plain HTTP. Do not use it on a network.

## Production with PostgreSQL

```sh
cp .env.example .env
uv run cspm generate-secret          # put the value into CSPM_SECRET_KEY in .env
```

Set `CSPM_DATABASE_URL=postgresql+psycopg://user:password@host:5432/database` in `.env`, then:

```sh
uv sync --frozen --no-dev
uv run --no-dev cspm migrate
uv run --no-dev cspm create-admin admin
uv run --no-dev cspm serve
```

The application listens on 127.0.0.1. Put a reverse proxy with TLS in front of it, let the proxy pass the
original `Host` header and set `X-Forwarded-For`, add that name to `CSPM_ALLOWED_HOSTS` and the address of the
proxy to `CSPM_TRUSTED_PROXIES`. Run one server process: scans run in a
thread of it.

## Docker Compose

```sh
cp .env.example .env                 # set CSPM_SECRET_KEY and POSTGRES_PASSWORD (letters and digits)
docker compose up -d --build
docker compose exec app cspm create-admin admin --generate
docker compose exec app cspm seed-demo     # optional
```

Both ports are open on this machine only. The application is at <http://localhost:8102>, PostgreSQL at 127.0.0.1:5442. Browsers accept the Secure
cookie on `localhost` without TLS. The container has no cloud credentials; give it some (a mounted profile
or a workload role) only if it should scan real accounts.

## Scanning AWS

Set `CSPM_LIVE_SCANS=true` in `.env` first; the example file and Docker Compose switch live scans off.

1. Create a role in each account with the policy in `collectors/policies/aws-scanner-policy.json`. It holds
   exactly the read operations the collector uses. The page *Cloud accounts* offers the same file.
   Give the management account (or a delegated administrator) the `organizations:` permissions, otherwise
   control policies are unknown and results stay conditional.
2. Let the host's AWS identity assume the role. Use an external ID if the role trusts another account.
3. In *Cloud accounts*, add the account with its role, or with the name of a profile on the host. Keys are
   never entered or stored; the standard AWS credential chain of the host is used.
4. *Scans*, *New scan*, *Read cloud accounts*.

The analysis is more complete when all accounts of an organisation are scanned together.

## Azure and Google Cloud

```sh
uv sync --frozen --extra azure --extra gcp
```

Azure uses `DefaultAzureCredential` and needs the role *Reader*. Google Cloud uses application default
credentials and needs *Viewer* and *Security Reviewer*. Read [LIMITATIONS](LIMITATIONS.md) first.

## Updating

See [OPERATIONS](OPERATIONS.md#upgrade), which also describes backup and restore.
