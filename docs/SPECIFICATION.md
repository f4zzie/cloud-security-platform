# Cloud Security Posture and Attack Path Analysis Platform: technical specification

## Question the product answers
"Which combinations of individually tolerable weaknesses let someone get from *here* to *something that matters*, what evidence supports each step, and which single fix breaks the most paths?"

## Pipeline
`collector -> normalised snapshot (immutable) -> IAM evaluator + checks -> graph -> path engine -> risk -> remediation`

## Modules
1. **Collectors**: provider adapter interface. AWS (boto3) is full: IAM (`GetAccountAuthorizationDetails`, access-key age, MFA, service-last-accessed), EC2, VPC/subnets/routes/IGW/NACL/SG, ELBv2, S3 (policy, ACL, public access block, encryption), RDS, Lambda (policy, role, env variable *names* only), KMS, Secrets Manager metadata (never values), SSM, CloudTrail, GuardDuty, Config, Organizations SCPs when readable. Multi-region, paginated, per-call error capture: `AccessDenied` becomes a recorded **coverage gap**, never "no finding".
   Azure and GCP adapters: real SDK-based inventory for a documented subset (compute, storage, network rules, role assignments), optional extras, tested offline.
   A botocore hook refuses every operation not on an explicit read-only allow-list. An IAM policy document for the minimal scanner role is shipped.
   Fixture collector loads snapshot files, so everything works without an account.
2. **IAM evaluator**: real policy evaluation: explicit deny, SCP, resource policy (same vs cross-account), permission boundary, identity policy, session considerations; Action/NotAction, Resource/NotResource, Principal/NotPrincipal, wildcards, policy variables. Conditions are three-valued: TRUE / FALSE / UNKNOWN; an unknown condition makes the result **conditional**, and the condition is shown. Trust-policy analysis (wildcards, external accounts without ExternalId, over-broad OIDC `sub`). Unused permissions only where last-accessed data exists.
   Privilege-escalation catalogue of at least 15 documented combinations, each with required permissions and prerequisites (e.g. PassRole+RunInstances needs an instance-profile role trusting EC2).
3. **Checks**: at least 35 original AWS checks as code with id, rationale, severity, evidence, remediation (text, CLI and Terraform, display only), references and CIS mapping where one truly applies. Results are pass / fail / unknown.
4. **Graph and paths (core)**: typed nodes (internet, principals, compute, data, network, account) and typed edges (`NETWORK_REACH`, `CAN_ASSUME`, `CAN_PASS_ROLE_TO`, `RUNS_AS`, `CAN_READ`, `CAN_WRITE`, `CAN_ESCALATE_TO`, `CAN_EXECUTE_ON`, ...). Every edge stores evidence, prerequisites and an assurance level:
   - `VALIDATED`: configuration conditions were all evaluated and hold
   - `CONDITIONAL`: holds if a named unknown condition holds
   - `THEORETICAL`: needs something configuration cannot show (such as a software flaw or stolen credential)

   Path assurance is the weakest edge. "Validated" means *configuration-validated*; the UI and reports state that no exploitation was attempted. Network reach is computed from route table + IGW + public IP + SG + NACL, not from the SG alone.
   Bounded search with dominated-path removal; each path has starting condition, steps, required permissions, affected resources, evidence, impact, remediation. **Choke-point analysis** ranks the edges whose removal breaks the most risk-weighted paths, and a **what-if simulator** recomputes paths with a proposed fix applied to an in-memory copy.
5. **Risk**: documented 0-100 formula over exposure, privilege, sensitivity (tags + user override), reachability, business impact, compensating controls; every score returns its factor breakdown.
6. **Integrations**: import Prowler (OCSF JSON) and Cloud Custodian output; findings are attached to graph nodes, deduplicated with native ones, and used to raise or lower path context. Runner invokes Prowler only if installed.
7. **History**: diff between snapshots (assets, permissions, findings, *new and closed attack paths*). Remediation tracking: open, in progress, accepted risk (expiry required), fixed; "fixed" is confirmed only by a later scan.
8. **UI**: overview, inventory, findings, IAM explorer ("who can do X on Y, and why"), attack-path graph with step evidence, choke points and what-if, risk, remediation, history, reports (HTML, JSON, CSV), scans, audit.

## Data
PostgreSQL primary (compose), SQLite for tests and quick demo. Tables: users, sessions, audit_log, cloud_accounts (role ARN/profile name only, no long-lived keys stored), scans, coverage_gaps, assets, asset_versions, findings, external_findings, graph_nodes, graph_edges, attack_paths, path_steps, risk_scores, remediation_items, asset_overrides.

## Safety
No write path to any cloud exists in the code; a test asserts that the allow-list has only read verbs and that the guard blocks others before a request leaves the process.

## MVP acceptance
A fixture AWS organisation (at least two accounts, about 60 or more resources) produces at least 6 distinct multi-step paths and at least 3 near-misses that must *not* be reported (blocked by SCP, boundary, NACL or explicit deny); the what-if of the top choke point removes the predicted paths. The live AWS collector is exercised against `moto`.

## Main risks
IAM false positives/negatives (mitigate: table-driven evaluator tests from AWS documented semantics); path explosion (mitigate: bounds + dominance, with a performance test); moto not equal to AWS (documented).
