# Demo

Meridian Retail is a fictional organisation with three AWS accounts and about 90 resources, scanned twice, one week apart. All data is synthetic
and marked as such on every page. Set it up as described in [INSTALLATION](INSTALLATION.md) (*Local demo with SQLite*), then open
<http://127.0.0.1:8102>.

## 1. Overview

![Overview](screenshots/overview.png)

The second scan has 28 attack paths with a total risk of 1,075; the first had 1,640. Four reads failed in the development account
(RDS, GuardDuty, CloudTrail, Config). The checks that need them say *could not be determined*, not *passed*.

## 2. An attack path

*Attack paths*, first entry: from anyone on the internet to `meridian-customer-records`.

![Path](screenshots/path.png)

1. The role `ci-deploy` trusts GitHub's identity provider without limiting the repository. Any GitHub user can assume it.
2. `ci-deploy` may assume `release-manager` in the production account, whose trust policy admits the whole development account.
3. `release-manager` may read the customer records.

None of the three looks alarming alone. Select a step, in the list or in the graph, to see the policy statement behind it, the permissions used and the fixes.
Every step is **validated**: all configuration conditions were evaluated and hold. Nothing was attempted.

## 3. The graph

![Graph](screenshots/graph.png)

*All matching* shows the paths together. A solid line with V is validated, a dashed line with C is conditional, a dotted line with T is theoretical.

## 4. What does not appear

*Coverage* lists 18 steps that a control stops, for example:

- `support-olga` may change user policies, but a service control policy denies it.
- `dev-ben` holds escalation permissions, but his permissions boundary does not include them.
- `batch-1` has a public address and an open security group, but its network ACL blocks internet traffic.
- `reporting` may read `meridian-payroll`, but cannot use the KMS key that encrypts it.

Further down, the page names the escalation techniques that the product does not evaluate, and those it does.

![Coverage](screenshots/coverage.png)

## 5. The most effective fix

![Choke points](screenshots/choke-points.png)

Removing the development account from the trust policy of `release-manager` closes 4 paths and removes 334 points. *What-if* applies the same change to a copy and shows
which paths close and which remain. Tick more fixes to combine them.

![What-if](screenshots/what-if.png)

## 6. Who can read the customer records?

![IAM explorer](screenshots/iam-explorer.png)

*IAM explorer*, everyone, `s3:GetObject`, `arn:aws:s3:::meridian-customer-records`. Of 26 principals only `release-manager` can: the bucket policy
denies all others, including the administrators.

## 7. History

![History](screenshots/history.png)

Fourteen paths closed during the week, among them public access to `meridian-legacy-exports`. One is new: somebody created the role `incident-debug` with
administrator access, and `contractor-raj` can assume it.

## 8. Results of other scanners

![Imports](screenshots/imports.png)

The demo loads small sample files in the formats of Prowler and Cloud Custodian. Each result is compared with the built-in checks. Serious results that no
built-in check covers raise the risk of the paths through the resource.

## 9. Follow up

![Remediation](screenshots/remediation.png)

*Track remediation* on a finding or path. Accepting a risk needs a reason and an end date. *Fixed* is confirmed only when a later scan no longer finds the problem.

*Reports* offers the scan as HTML, JSON and CSV.
