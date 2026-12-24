# Architecture

```mermaid
flowchart LR
  aws[AWS, Azure, Google Cloud] -- "read only" --> collectors
  file[Snapshot file] --> collectors
  collectors --> snapshot[("Snapshot<br>and coverage gaps")]
  snapshot --> iam[IAM evaluation]
  snapshot --> network[Network model]
  snapshot --> checks[Checks]
  iam --> graph[Graph]
  network --> graph
  graph --> search[Path search] --> risk[Risk]
  checks --> risk
  scanners[Prowler, Custodian results] --> correlation --> risk
  risk --> fixes[Choke points, what-if]
  risk --> store[("Database")]
  fixes --> store
  store --> api[API] --> ui[Web interface, reports]
```

| Directory | Contents | Depends on |
|---|---|---|
| `analyzers/` | Snapshot model, `iam/` evaluator, network reachability, `checks/`, sensitivity, risk, correlation | nothing |
| `attack_paths/` | Graph, escalation catalogue, path engine, fixes, what-if, choke points | `analyzers` |
| `attack_paths/building/` | The parts of the graph construction: `identities`, `escalation`, `resources`, `federation`, `network`, and the `workbench` they share. `attack_paths/builder.py` puts them in order | `analyzers` |
| `collectors/` | AWS, Azure, Google Cloud, fixture files, importers, Prowler runner | `analyzers.model` |
| `backend/app/` | `api` (routes), `services` (use cases), models, configuration, command line | all above |
| `frontend/` | React application, uses only `/api/v1` | |

The engine knows neither database nor HTTP. `attack_paths.analysis.analyze(snapshot)` can be called alone.

One escalation path, as the graph stores it:

```mermaid
flowchart LR
  user([User]) -- "CAN_ESCALATE_TO: update a stack<br>conditional or validated" --> role([Role of the stack])
  role -- "HAS_ADMIN<br>validated" --> admin{{Administrator of the account}}
```

## Snapshot

A collector returns accounts, assets (type, configuration, tags) and **coverage gaps**. A read that fails
becomes a gap with service, operation and error code; a field that could not be read is listed in the asset's
`unknown` map. Later stages must treat both as "not known". The stored snapshot never changes. Repeated analysis
(after an override or an import) replaces results, not the snapshot.

### Long scans

```mermaid
sequenceDiagram
  participant S as Scan
  participant T as AWS STS
  participant A as AWS APIs
  S->>T: AssumeRole (one hour, only the configured role)
  S->>A: reads
  Note over S: 15 minutes before the end
  S->>T: AssumeRole again
  alt renewed
    S->>A: further reads
  else refused until the end, or AWS answers "expired"
    Note over S: session lost, nothing more is sent,<br>every remaining read becomes a coverage gap
  end
```

Throttled and failed reads are repeated up to four times with growing pauses, a refused one is not. Credentials exist in memory only.

## IAM evaluation

`analyzers/iam/evaluator.py` decides one request with three-valued logic (true, false, unknown):

1. An explicit deny that applies in any policy wins.
2. Resource control policies of the resource's account and service control policies of the principal's account
   must allow at every level of the organisation. They do not apply to the management account or to
   service-linked roles.
3. Same account: the identity policies, limited by the permissions boundary and session policies, or the resource
   policy must allow. Role trust policies and KMS key policies must allow in any case.
4. Across accounts: both sides must allow.

If an input that decides the result is unknown (an unreadable policy, a condition on a value that configuration
does not contain), the outcome is *conditional* and names what must hold. `authorizer.py` collects the policies
for a principal and a resource from the snapshot; `explorer.py` answers "who can do X on Y".

## Network

Traffic is a set of rectangles over source address and TCP port. Security groups, network ACLs (in rule order,
including return traffic) and routes are applied to them. "Reachable from the internet" needs a route to an
internet gateway, a public address and rules that let a large public range through.

## Graph and assurance

| Edge | Meaning |
|---|---|
| `NETWORK_REACH` | can open TCP connections to an endpoint |
| `POTENTIAL_EXECUTION` | a flaw in the reachable service could give code execution (always theoretical) |
| `CAN_EXECUTE_ON` | can run code on compute, for example through Systems Manager or new function code |
| `RUNS_AS` | compute holds the credentials of a role |
| `CAN_ASSUME` | can assume a role |
| `CAN_ESCALATE_TO` | can gain a role or administrator access through a catalogued technique |
| `CAN_PASS_ROLE_TO` | may pass a role to a service; informational, never a step by itself |
| `HAS_ADMIN`, `CAN_READ`, `CAN_WRITE` | administrator access; access to a data store or secret |
| `CREDENTIAL_FOR` | a secret holds the credentials of a database |

Every edge stores evidence, permissions, prerequisites, the fixes that remove it, and an assurance level:

- **validated**: every configuration condition was evaluated and holds
- **conditional**: holds if a named unknown condition holds
- **theoretical**: needs something configuration cannot show, such as a flaw in software

A step that a guardrail stops (control policy, boundary, network ACL, explicit deny, KMS, public access block,
IMDSv2) is stored as a *blocked step* with the reason, and is not an edge.

Some techniques need something that no snapshot shows (an installed agent, a build that starts). They carry an assumption and are always conditional.
Stacks and build projects were not read by the first version. `Account.listed_types` says whether they were; if not, the step is conditional. Techniques that are not evaluated
are listed in `attack_paths/escalation.py` (`NOT_COVERED`) and shown with every result.

## Path search

Paths start at the internet, foreign accounts, identity providers and IAM users, and end at sensitive data
stores, secrets or administrator access. The search expands partial paths best first: strongest weakest link, then fewest
steps. Each node is expanded at most 12 times per start, a path has at most 10 steps, and at most 4 paths are
kept per start and target. This bounds the work. If a bound was reached, the result says so.

A path that passes through another reported path's target, or repeats it with a longer way, is dominated.
Paths that only follow from another one ("implied") are not listed, but their number is shown and they count in
the total risk. A user who simply holds a permission directly is not an attack path; the checks cover that.

## Risk

Scores from 0 to 100 order work. They are not probabilities. Each score is stored with its factors.

```
path    = 100 x reachability x (0.30 exposure + 0.20 privilege + 0.30 sensitivity + 0.20 business impact)
              x (1 - 0.15 x compensating controls)
finding = 100 x severity x (0.40 + 0.60 x context)
context = 0.35 on attack path + 0.25 exposure + 0.25 sensitivity + 0.15 business impact
```

Reachability falls with weaker assurance and with every further step. The values of all factors are at the top
of `analyzers/risk.py`. Critical starts at 70, high at 50, medium at 30, low at 10. The total path risk is the sum of
the worst path between each start and target. Sensitivity comes from tags, then names and types, unless a user overrides it.

## Choke points and what-if

Every step proposes fixes. For the ranking, candidates are estimated on the graph; the best ones are then **applied
to a copy of the snapshot, and graph, paths and risk are computed again**. Only these numbers are shown. The sequence of
fixes repeats this after each one. The what-if page does the same for any chosen set. A result can contain paths that
"appear": they existed before but were hidden behind a shorter variant.

## Imported scanner results

Each Prowler or Custodian result is matched to a resource and compared with the built-in check for the same question:
*confirms*, *contradicts*, *fills a gap* (the built-in check could not decide), *new* or *unmatched*. Only failing results
that no built-in check covers raise a path's risk, so nothing counts twice. Passing results of detective
controls count as compensating controls.

## Backend

- One thread in the server process takes queued scans and analyses from the database, one at a time. A job that was running when the
  server stopped is marked as interrupted.
- After an override or an import, the newest scan of the affected accounts is analysed again.
- The IAM explorer and what-if need the analysis in memory. The last two are cached; others are rebuilt from the snapshot.
- Remediation items follow a finding or path across scans. A user may set "fixed", but only a later scan confirms or
  reopens it, and a scan with new coverage gaps confirms nothing.
