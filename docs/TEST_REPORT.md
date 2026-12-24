# Test report

Results of runs on 23 December 2026 on one Linux workstation, Python 3.12, PostgreSQL 18, Chromium.
No live cloud account was used. [LIMITATIONS](LIMITATIONS.md) lists what that leaves open.

## Automated tests

| Command | Result | Time |
|---|---|---|
| `pytest tests/unit` | 1051 passed | 97 s |
| `pytest tests/integration/collectors/test_aws_failures.py` | 57 passed | 100 s |
| `pytest tests/integration --ignore tests/integration/collectors/test_aws_failures.py` | 99 passed | 145 s |
| `pytest tests/app -m "not postgres"` (SQLite) | 249 passed, 238 deselected | 353 s |
| `pytest tests/app -m postgres` (PostgreSQL 18 in a container) | 238 passed, 249 deselected | 224 s |
| `pytest tests/e2e` (real server and browser) | 15 passed | 124 s |
| `npm --prefix frontend test` | 18 passed | 3 s |

No test was skipped or failed. The first four ran with `--cov`, which makes them slower, and two suites ran at the same time.
The SQLite run includes 11 tests that do not depend on the kind of database.

Coverage of the first four runs together, lines and branches: **95 %**. The lowest files are `backend/app/services/scans.py` (83 %) and
`attack_paths/whatif.py` (85 %). PostgreSQL and browser runs are not counted.

## Static checks and audits

| Command | Result |
|---|---|
| `ruff check .`, `ruff format --check .` | clean |
| `mypy` | no issues in 88 files |
| `npm --prefix frontend run typecheck` | clean |
| `bandit -r backend collectors analyzers attack_paths -ll` | no finding of medium or high severity |
| `pip-audit` on the locked versions, with extras | no known vulnerabilities |
| `npm --prefix frontend audit` | 0 vulnerabilities |

## Manual checks

- **Fresh copy.** The files without environments, builds, database and `.env` were copied to an empty directory and the SQLite instructions in
  INSTALLATION followed. Install and build, migration, administrator, demo data, server, login and reading paths worked.
- **Docker Compose.** `docker compose up -d --build` with a new `.env`. Both containers became healthy; an administrator was created, the demo loaded, and
  login returned a `Secure`, `HttpOnly`, `SameSite=strict` cookie. The application ran as uid 10001 and could not write to its files. The generated password did not appear in the log.
- **Screenshots.** The pictures in `docs/screenshots` come from the browser tests and were looked at.

## Faults found and corrected in this review

- A public bucket ACL was reported as a path although the bucket policy denied it.
- The network ACL and the client address were not considered for targets of a Network Load Balancer.
- `iam:AssociatedResourceArn` was treated as satisfied instead of unknown.
- The choke-point ranking missed the most effective fix when access depended on a resource policy. All fixes are now compared by brute force.
- Block Public Access was offered as a fix for access inside the same account, which it does not affect.
- The list of services covered by resource control policies had a spelling error.
- Prowler inherited the application's own secrets through the environment.
- Behind a reverse proxy, all clients shared one login limit.
