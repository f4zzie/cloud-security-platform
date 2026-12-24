# Release status

**Preview (0.2.0a1).** Good for learning, for the demo, and for exploring snapshots of a test organisation. Do not base decisions about a real organisation on
it alone, because its results have never been compared with AWS.

| Area | State |
|---|---|
| IAM evaluation, network model, paths, choke points | Tested against cases from the AWS documentation. Not compared with AWS |
| AWS collector | Tested against moto, an imitation. No real account was ever read |
| Comparison with the IAM policy simulator | Script with 27 cases, tested offline. **Never run against AWS** |
| Azure, Google Cloud | Inventory and seven checks, tested with made-up answers. No paths |
| Prowler, Cloud Custodian | Importers follow the documented formats. The programs were not run |
| Application, roles, sessions, reports | Tested on SQLite and PostgreSQL, and in a browser |
| Size | Measured up to 1,298 synthetic resources |
| Many users, long operation | Not tested |

## Missing for a beta

1. The simulator comparison in a test account, without unexplained differences ([AWS_VALIDATION](AWS_VALIDATION.md)).
2. A scan of a real test organisation, with the resource counts compared.
3. A long scan with a real renewal of the session.

## Missing for a stable release

- Experience with several organisations of different size, and a review of missed and wrong paths.
- An independent security review of the application.

See also [LIMITATIONS](LIMITATIONS.md) and [ROADMAP](ROADMAP.md).
