# Test report

Results of runs on 24 December 2026 for version 0.2.0a1 on one Linux workstation that was busy with other work, Python 3.12, PostgreSQL 18, Chromium.
No live cloud account was used. [LIMITATIONS](LIMITATIONS.md) lists what that leaves open.

## Automated tests

| Command | Result | Time |
|---|---|---|
| `pytest tests/unit tests/integration` | 1330 passed (1156 and 174) | 447 s |
| `pytest tests/app -m "not postgres"` (SQLite) | 271 passed, 259 deselected | 527 s |
| `pytest tests/app -m postgres` (PostgreSQL 18 in a container) | 258 passed, 1 skipped, 271 deselected | 320 s |
| `pytest tests/e2e` (real server and browser) | 17 passed, one of them in a second run | 147 s |
| `npm --prefix frontend test` | 19 passed | 5 s |
| `make smoke`, `make image-test` | passed | |

The skipped test needs SQLite. One test of the HTML report was added after the long run and passed on its own on SQLite.

Coverage of the first two runs together, lines and branches: **95 %**. PostgreSQL and browser runs are not counted.

## Static checks and audits

| Command | Result |
|---|---|
| `ruff check .`, `ruff format --check .` | clean |
| `mypy` | no issues in 97 files |
| `npm --prefix frontend run typecheck` | clean |
| `bandit -r backend collectors analyzers attack_paths -ll` | no finding of medium or high severity |
| `pip-audit` on the locked versions, with extras | no known vulnerabilities |
| `npm --prefix frontend audit` | 0 vulnerabilities |
| `gitleaks` on the whole history | no leaks; two made-up values in three test files are permitted |

## Comparison with AWS

**Not done.** `scripts/validate_iam.py` has 27 cases. The engine gives the documented answer in all of them, and the requests have the form that AWS's API
description asks for. AWS was not asked.

## Speed

See [TESTING](TESTING.md#speed-of-the-analysis). The results of 45 organisations before and after the change were identical.

## Manual checks

- **Fresh copy** (version 0.1.0). The files without environments, builds, database and `.env` were copied to an empty directory and the SQLite instructions in
  INSTALLATION followed. Install and build, migration, administrator, demo data, server, login and reading paths worked.
- **Docker Compose** (version 0.1.0). `docker compose up -d --build` with a new `.env`. Both containers became healthy; an administrator was created, the demo loaded, and
  login returned a `Secure`, `HttpOnly`, `SameSite=strict` cookie. The application ran as uid 10001 and could not write to its files. The generated password did not appear in the log.
- **Docker Compose** (version 0.2.0a1). A throwaway stack became healthy and loaded the demo. The limits on memory, processors and processes were in effect.
- **Backup and restore** with the commands in [OPERATIONS](OPERATIONS.md), on that stack and with SQLite: same number of paths, steps and audit entries afterwards.
- **The image test itself.** With a writable file system, with capabilities or as root it fails, as it should.
- **Screenshots.** The pictures in `docs/screenshots` come from the browser tests and were looked at.

## Faults found and corrected

Version 0.2.0a1: see the [changelog](../CHANGELOG.md).

Version 0.1.0:

- A public bucket ACL was reported as a path although the bucket policy denied it.
- The network ACL and the client address were not considered for targets of a Network Load Balancer.
- `iam:AssociatedResourceArn` was treated as satisfied instead of unknown.
- The choke-point ranking missed the most effective fix when access depended on a resource policy. All fixes are now compared by brute force.
- Block Public Access was offered as a fix for access inside the same account, which it does not affect.
- The list of services covered by resource control policies had a spelling error.
- Prowler inherited the application's own secrets through the environment.
- Behind a reverse proxy, all clients shared one login limit.
