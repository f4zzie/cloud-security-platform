# Database

PostgreSQL is the primary database. SQLite is supported for a single user, the demo and tests. The schema is
created only by Alembic (`cspm migrate`, `backend/migrations`). Times are stored in UTC.

| Table | Contents |
|---|---|
| `users` | Name, Argon2id hash, role |
| `sessions` | HMAC of the session token, idle and absolute expiry |
| `login_failures` | Recent failed logins, for throttling |
| `audit_log` | Who did what and when. Triggers refuse `UPDATE` and `DELETE` |
| `cloud_accounts` | Account id, profile or role name, external ID, regions. No keys |
| `scans` | Status, source, `synthetic` flag, scope (hash of provider and accounts), summary, choke points |
| `coverage_gaps` | Reads that failed during a scan |
| `assets` | One row per cloud resource |
| `asset_versions` | Configurations of a resource. Unchanged ones are shared between scans |
| `scan_assets` | Which version a scan saw, with risk, sensitivity and number of paths |
| `asset_overrides` | Sensitivity and criticality set by users |
| `findings` | Result of each check on each resource: pass, fail or unknown, with evidence |
| `external_findings` | Imported Prowler and Custodian results and how they relate to the built-in checks |
| `graph_nodes`, `graph_edges` | The graph of a scan. Edges hold evidence, permissions and fixes |
| `blocked_steps` | Steps stopped by a guardrail, with the reason |
| `attack_paths`, `path_steps` | Paths and their steps. `key` is the same for the same route in every scan |
| `risk_scores` | Factors behind the score of a path, finding or resource |
| `remediation_items`, `remediation_events` | Tracked work and its history |

`login_failures`, `scan_assets`, `blocked_steps` and `remediation_events` are additions to the specification.

Deleting a scan removes its results and the asset versions that no other scan uses. Remediation items stay.

## Commands

```sh
uv run cspm migrate                                               # upgrade to the newest schema
pg_dump --format=custom "postgresql://user@host/database" > cspm.dump   # backup
```

A new migration: change `backend/app/models.py`, add a file in `backend/migrations/versions`, and run
`tests/app/test_migrations.py`. It upgrades, downgrades and compares the result with the models.
