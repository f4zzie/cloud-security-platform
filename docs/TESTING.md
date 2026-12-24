# Testing

No test needs a cloud account. `tests/conftest.py` removes all `AWS_` variables, sets dummy credentials, points the AWS files to
`/dev/null` and blocks every connection that does not go to this machine. `tests/unit/collectors/test_isolation.py` tests that.

```sh
uv sync --frozen --all-extras        # the Azure and Google Cloud tests need the extras
npm --prefix frontend ci
```

| Command | Covers | Time |
|---|---|---|
| `uv run pytest tests/unit` | IAM evaluator, network, checks, graph, paths, choke points, risk, importers, adapters | 1 min |
| `uv run pytest tests/integration` | AWS collector, read-only guard, renewal and loss of sessions, against moto | 3 min |
| `uv run pytest tests/app` | Migrations, API, roles, sessions, uploads, workflows, on SQLite | 2 min |
| `uv run pytest tests/app -m postgres` | The same on PostgreSQL | 3 min |
| `uv run pytest tests/e2e` | A real server and a real browser, with accessibility checks | 2 min |
| `npm --prefix frontend test` | Graph layout, formatting, components | 5 s |
| `make lint` | ruff, mypy, TypeScript | |
| `make audit`, `make secrets` | Known vulnerabilities; secrets in the git history (needs Docker) | 1 min |
| `make smoke` | The installed program with an empty database in a temporary directory | 20 s |
| `make image-test` | Builds the image, starts it without network and checks its restrictions | 3 min |

`make test` runs everything except PostgreSQL and the browser. The two halves of the integration tests are independent and can run at the
same time: `tests/integration/collectors/test_aws_failures.py`, and the rest.

## PostgreSQL

Any empty server will do. Each test module creates and drops its own database, so the user must be allowed to do that.

```sh
docker run -d --rm --name cloud-security-platform-testdb -e POSTGRES_PASSWORD=test-only -p 127.0.0.1:5442:5432 postgres:18
export CSPM_TEST_POSTGRES_URL=postgresql://postgres:test-only@127.0.0.1:5442/postgres
uv run pytest tests/app -m postgres
docker stop cloud-security-platform-testdb
```

Without the variable these tests are skipped.

## Browser

```sh
npm --prefix frontend run build
uv run playwright install chromium   # or set CSPM_TEST_BROWSER to an installed Chromium
uv run pytest tests/e2e
```

Port 8102 must be free. `CSPM_SCREENSHOTS=docs/screenshots` writes the pictures used in the documentation. `CSPM_TRACES=test-results` keeps a
Playwright trace of each failed test; GitHub Actions stores them as an artifact.

## AWS

`scripts/validate_iam.py` compares the IAM evaluation with AWS's policy simulator in a test account of your own. It has not been run yet, see [AWS_VALIDATION](AWS_VALIDATION.md).

## Speed of the analysis

`tests/unit/paths/test_performance.py` does not look at the clock. It counts what the analysis does (policy evaluations, network
questions, search steps) and checks that the counts grow no faster than the number of steps in the graph. The result is the same on every machine. Times come from a separate
script:

```sh
uv run python scripts/benchmark.py --scales 1 2 4 --digest new.json   # add --varied 40 for random organisations
```

`--digest` writes a fingerprint of every graph and every path. Run it before and after a change of the engine; equal files mean equal
results. Measured on 2026-12-24 on a four-core laptop that was busy with other work (CPU time in brackets; release 0.1 is commit `40a355a`):

| Assets | Steps in the graph | Paths | Release 0.1 | Now |
|---|---|---|---|---|
| 338 | 4,314 | 174 | 10.6 s (7.1 s) | 1.8 s (1.6 s) |
| 658 | 16,630 | 578 | 38.5 s (26.6 s) | 7.0 s (5.8 s) |
| 1,298 | 65,262 | 2,056 | 128.8 s (98.8 s) | 36.0 s (23.8 s) |

The fingerprints of these three and of 40 random organisations and both demo snapshots were identical.

## How the difficult parts are tested

- **IAM**: tables of cases that restate the AWS documentation and name the page (`tests/unit/iam`).
- **Precision of paths**: for each control (control policy, boundary, network ACL, explicit deny, KMS, public access block, IMDS) there is
  a case it stops and the same case without it. The demo organisation has a list of paths that must exist and near-misses that must not.
- **Choke points**: every candidate fix is applied and recomputed by brute force; none may beat the ranking, and every fix
  must remove or weaken the step that proposes it.
- **Failed reads**: the listings and the single reads of the collector are made to fail one at a time. Each must become a gap, and no check may pass because of it.

## Interpreting search cost

`uv run python scripts/benchmark.py --scales 1 2 4` reports assets, graph
edges, queue removals, actual expansions, pairs with more results than retained,
returned paths, wall time, CPU time, process high-water RSS (Linux) and completeness.
An expansion means a state reached outgoing-edge traversal after the arrival
and depth checks; not every queue removal expands. Memory is cumulative within
the process, not memory allocated by a single case. Counts do not affect ranking.

Repeated arrivals at shared nodes and competing results for the same pair reach
different limits. Neither the path count nor a fast time means that all alternatives
were considered. A pair cap alone also makes the result incomplete. A complete
search describes only the supplied graph; it does not certify collector completeness.
