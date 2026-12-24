# Operations

## Backup

The database holds everything except the settings: scans, users, audit log, remediation. Keep `.env` as well, in another place.
A backup describes the weaknesses of your accounts. Store it encrypted and restrict who can read it.

**PostgreSQL**, while the application runs:

```sh
pg_dump --format=custom "postgresql://cspm@127.0.0.1:5442/cspm" > cspm.dump
docker compose exec -T db pg_dump -U cspm --format=custom cspm > cspm.dump     # with Docker Compose
```

**SQLite.** Do not copy the file while the server runs; use SQLite's own backup:

```sh
python3 -c "import sqlite3; s = sqlite3.connect('data/cspm.db'); d = sqlite3.connect('cspm-backup.db'); s.backup(d)"
```

## Restore

Restore into an **empty** database, look at it, and only then point `CSPM_DATABASE_URL` to it. The old database stays untouched until you are sure.

```sh
docker compose stop app
docker compose exec db createdb -U cspm cspm_restored
docker compose exec -T db pg_restore -U cspm --exit-on-error --no-owner -d cspm_restored < cspm.dump
CSPM_DATABASE_URL=postgresql+psycopg://cspm:<password>@127.0.0.1:5442/cspm_restored uv run cspm migrate
```

`migrate` brings a backup of an older version up to date and changes nothing in a current one. For SQLite, stop the server and put the backup in place of
`data/cspm.db`.

If the restored database is used with another `CSPM_SECRET_KEY`, everybody has to log in again. Nothing else depends on the key.

Try a restore before you need one. The commands were run with the demo data on SQLite and PostgreSQL 18: same number of paths, steps and audit
entries, and the audit log still refused changes.

## Upgrade

1. Read the [changelog](../CHANGELOG.md).
2. Make a backup.
3. Stop the server. A running scan is marked as interrupted; start it again afterwards.
4. Get the new version, then `uv sync --frozen`, `npm --prefix frontend ci` and `npm --prefix frontend run build`; with Docker
   `docker compose build`.
5. `uv run cspm migrate`. The container does this itself when it starts. The server refuses to start on an outdated schema.
6. Compare the policy of the scanner roles with `collectors/policies/aws-scanner-policy.json`. A permission that is missing becomes a coverage gap, not an error.
7. Start the server and scan again. Old scans keep the results they were analysed with.

**Going back** means restoring the backup with the old version. Migrations can be reversed, but new data may be lost.

A new major version of PostgreSQL cannot read the old data directory. Dump, create a new volume, restore.

## Watching it

- `GET /api/v1/health` answers without login and checks the database. The container uses it as its health check.
- The log is JSON lines on standard error, with a request id that also appears in error messages.
- The number of scans grows the database. Delete old scans on the *Scans* page; remediation items stay.
- Memory grows with the size of the organisation. The analysis of 1,298 resources needed about 330 MB. Compose limits the application to 2 GB.
