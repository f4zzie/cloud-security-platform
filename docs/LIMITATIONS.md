# Limitations

## Not tested against the real thing

- **No live cloud account was used.** The AWS collector is tested against moto, an imitation that differs from AWS in places. The Azure and
  Google Cloud adapters are tested with the real client libraries against answers written for the tests.
- **Prowler and Cloud Custodian were not run.** Importers follow their documented output formats; the Prowler runner is tested with a stand-in program.
- The CI workflow has not run on GitHub.

## AWS analysis

| Area | Not covered |
|---|---|
| Services | Only those listed in the [scanner policy](../collectors/policies/aws-scanner-policy.json). ECS, EKS, DynamoDB, SNS, SQS, API Gateway, CloudFront and others are not read, so paths through them are missing |
| Network | VPC peering, transit gateways, VPNs, endpoints, shared subnets and network firewalls. Traffic between VPCs counts as blocked. A rule with a prefix list is conditional |
| Load balancers | The client-address setting of a Network Load Balancer is not read; if only one setting lets traffic through, the step is conditional |
| S3 | ACLs of single objects, access points, and grants to a canonical user ID |
| IAM | Session policies and session tags of a real session, IAM Identity Center assignments, VPC endpoint policies |
| Conditions | Values that only exist at request time (source address, MFA, tags of the request) make a result conditional |
| Software | Flaws in a reachable service are unknown. Such steps are always theoretical |
| Secrets | Contents are never read. Only a master password that RDS manages itself is linked to its database |

A missing path is therefore not proof of safety, above all in a scan with coverage gaps. Results describe the moment of the scan.

## Path search

The search is bounded: at most 10 steps per path, 4 paths per start and target, 12 expansions per node. The result says when a limit was
reached. Risk scores order work; they are not probabilities and were not calibrated against incidents.

Choke points: 12 candidates are recomputed by default. Combinations of fixes are examined step by step, not exhaustively, so the sequence is good but
not proven to be the best possible.

## Azure and Google Cloud

Inventory of virtual machines, storage, network rules and role assignments, with seven checks. There is no evaluation of permissions, no graph and no attack path.

## Application

- One server process. Scans run one after the other in a thread of it.
- Every user sees every account. There is no single sign-on and no second factor.
- No schedule for scans, no notifications and no ticket system.
- Fixes are shown as text, AWS CLI and Terraform for a person to review. They are not applied, and the snippets were not run against AWS.
