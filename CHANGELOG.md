# Changelog

## 0.2.0a1 (not released)

### Results that can change

- 13 more escalation techniques: rewriting the policy of a bucket, a secret or a KMS key; replacing the metadata of a SAML provider; updating stacks and
  build projects that already act with a role; EC2 Instance Connect; passing a role to Auto Scaling, spot requests, Glue sessions and training jobs.
- `passrole-ecs` and `passrole-lambda-event` are conditional, because the snapshot cannot show the cluster or the event source they need.
- Known techniques that are not evaluated are listed on the Coverage page, in the API and in reports.

### Changed

- **The scanner policy has three new read permissions**: `cloudformation:DescribeStacks`, `codebuild:ListProjects` and `codebuild:BatchGetProjects`. Update the
  scanner roles; until then the reads are coverage gaps and the related steps conditional.
- `.env.example` and Docker Compose switch live scans off. Set `CSPM_LIVE_SCANS=true` to read real accounts.
- Docker Compose limits memory, processors and processes. Images and GitHub Actions are pinned by digest.
- The analysis of 1,298 resources takes 24 s of processor time instead of 99 s, with identical results.

### Fixed

- The session of the scanner role is renewed during scans longer than an hour. A lost session leaves a partial scan with coverage gaps.
- Parallel logins could pass the login limits, and a stranger could lock a user out.
- A search text typed just before leaving a page took the user back to it.
- The database was locked for writing while an analysis ran.
- Deleting a scan during its analysis led to error 500.

## 0.1.0 (2026-12-23)

First version.
