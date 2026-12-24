# Cloud Security Posture and Attack Path Analysis Platform

Reads the configuration of an AWS organisation and answers one question: *which combinations of
individually tolerable weaknesses lead from an outsider or a leaked credential to something that
matters, what proves each step, and which single change closes the most of these routes?*

It evaluates IAM policies and network paths itself, builds a graph from the results and searches it.
It only reads configuration. It never changes a cloud account and never attempts a step it reports.

> **Preview.** Tested without a cloud account. Its answers have not been compared with AWS yet, see [RELEASE_STATUS](docs/RELEASE_STATUS.md).

![Attack-path graph](docs/screenshots/graph.png)

## What it does

- **IAM evaluation**: explicit deny, service and resource control policies, permissions boundaries,
  resource policies in the same and across accounts, trust policies, `NotAction`/`NotResource`,
  policy variables and conditions. What configuration cannot decide is reported as *conditional*.
- **Network reachability** from route tables, gateways, public addresses, security groups and network ACLs.
- **Attack paths** whose every step carries evidence and an assurance level: validated, conditional or
  theoretical. A path is as strong as its weakest step. "Validated" means that every configuration
  condition was evaluated and holds, not that anybody tried it.
- **Choke points and what-if**: fixes are applied to a copy of the snapshot and everything is computed again.
- **55 AWS checks** that answer pass, fail or *unknown*. A failed read is a coverage gap, never a pass.
- **42 privilege-escalation techniques** with their prerequisites, and a list of known ones that are not evaluated
  ([both](docs/CHECKS.md)).
- **Prowler and Cloud Custodian imports**, compared with the built-in checks and used in the risk of paths.
- History between scans, remediation tracking that only a later scan can confirm, and reports in HTML, JSON and CSV.
- Azure and Google Cloud: inventory and seven checks for a small subset, without attack paths.

## Quick start

Needs Python 3.12, [uv](https://docs.astral.sh/uv/) and Node.js 22.12 or newer. No cloud account is needed for the demo.

```sh
uv sync --frozen
npm --prefix frontend ci
npm --prefix frontend run build
export CSPM_ENVIRONMENT=development
uv run cspm migrate
uv run cspm create-admin admin      # asks for a password of at least 12 characters
uv run cspm seed-demo               # a fictional organisation, about 10 seconds
uv run cspm serve                   # http://127.0.0.1:8102
```

PostgreSQL, Docker Compose and scans of real accounts are described in [INSTALLATION](docs/INSTALLATION.md).
[DEMO](docs/DEMO.md) is a guided tour with screenshots.

## Documentation

| | |
|---|---|
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Modules, evaluation rules, path search, risk formulas |
| [INSTALLATION](docs/INSTALLATION.md), [CONFIGURATION](docs/CONFIGURATION.md) | Setup, settings, scanning AWS |
| [USAGE](docs/USAGE.md), [DEMO](docs/DEMO.md) | Working with results; a tour of the demo |
| [OPERATIONS](docs/OPERATIONS.md) | Backup, restore, upgrade |
| [RELEASE_STATUS](docs/RELEASE_STATUS.md), [CHANGELOG](CHANGELOG.md) | How far the product is, and what changed |
| [API](docs/API.md), [DATABASE](docs/DATABASE.md) | Routes and tables |
| [SECURITY](docs/SECURITY.md) | Protection of the application and of the scanned accounts |
| [TESTING](docs/TESTING.md), [TEST_REPORT](docs/TEST_REPORT.md) | How to test, and results of real runs |
| [AWS_VALIDATION](docs/AWS_VALIDATION.md) | Comparing the results with AWS in a test account |
| [LIMITATIONS](docs/LIMITATIONS.md), [ROADMAP](docs/ROADMAP.md) | What is not covered or not tested |
| [CHECKS](docs/CHECKS.md), [DEVELOPMENT](docs/DEVELOPMENT.md), [SPECIFICATION](docs/SPECIFICATION.md) | Catalogue, working on the code, original specification |

## Licence

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
