# Validation against AWS

**State: not done.** The procedure and the script exist and are tested offline. Nobody has run them against an AWS account yet, so no result here or
elsewhere in this repository says that AWS agrees with the analysis.

Use a separate test account without real data. Never use production credentials for this.

## 1. The IAM evaluation

`scripts/validate_iam.py` holds 27 cases: explicit deny, permissions boundaries, resource policies, conditions, role assumption, resource-specific
permissions and a missing trust policy. Each names the AWS page it restates. Without arguments the script contacts nothing and only shows the engine's
own answers:

```sh
uv run python scripts/validate_iam.py
```

To compare with AWS, create an IAM user or role in the test account with this policy and a named profile for it:

```json
{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:SimulateCustomPolicy", "Resource": "*"}]}
```

```sh
uv run python scripts/validate_iam.py --profile cspm-test --account 123456789012 --output result.md
```

The script stops if the profile belongs to another account. It can call `sts:GetCallerIdentity` and `iam:SimulateCustomPolicy` and nothing else; both
only read. The policies travel inside the request, so nothing has to be created in the account.

`DIFFER` means that the engine or the case is wrong. Find out which before changing either, and keep the case as a test. The exit code is 1 in that case.

What the simulator cannot answer, [according to AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html):

- Trust policies of roles. Create two roles in the test account by hand, one that trusts the caller and one that does not, and let the
  script try both with `--role ARN`. This calls `sts:AssumeRole`; the credentials in the answer are dropped at once. The caller then also needs
  `sts:AssumeRole` on the two roles.
- Resource control policies, VPC endpoint policies and role chaining. If the test account belongs to an organisation, its service control policies
  take part in the simulation and can cause differences.

## 2. The collector

1. Create the scanner role with exactly `collectors/policies/aws-scanner-policy.json` and a trust policy for the host's identity with an external ID.
2. Add the account and start a scan. Use an empty development database.
3. Compare the coverage gaps with what the role may not read. There should be none, except `organizations:` calls outside the management account.
4. Compare the number of resources of each type with the console or with AWS Config.
5. In CloudTrail, look at the events of the session `cspm-read-only`: every one must have `readOnly: true`, apart from
   `GenerateServiceLastAccessedDetails` if past use was requested.

## 3. Attack paths

Build a few of the situations in `collectors/authoring.py` in the test account, for example a role that a user can pass to Lambda, and compare the result
with the page. Do not perform the escalation; `iam:SimulatePrincipalPolicy` answers whether each permission of a step is granted.

## Keeping the result

Store the table with the date, the account's purpose and the commit. Then update [TEST_REPORT](TEST_REPORT.md) and [LIMITATIONS](LIMITATIONS.md) with what
was compared, and only that.

## Evidence gates for independent review

No live result is bundled. Freeze the snapshot and cases before accepting any
reference answer. For each row record the case ID, decision, missing context,
reference source, timestamp, anonymized input version and discrepancy status.
Do not include credentials. A simulator request-shape test or expected constant
in the same repository is not an independent answer.

- Identity policy: identity-allow and nothing-allows. Require matching grant and
  implicit denial from an external policy decision.
- Explicit deny: explicit-deny and deny-of-another-action. Do not collapse
  explicit deny and absence of a grant.
- Resource policies: same-account, named principal and cross-account controls.
  Compare only for principal types supported by the reference executor.
- Permission boundaries: boundary-silent, boundary-allows, boundary-denies.
  Preserve the distinction between user and role principals.
- Conditions: matching, mismatching and missing context. Compare the actual
  missing key as well as the decision, not just the presence of some missing key.
- SCP: require independently reviewed organization evidence for a permitted
  case and an inherited restriction. Do not count an identity-only simulation.
- RCP: require independent evidence at the resource account for an applicable
  service, an explicit restriction and an unsupported-service control.
- Role assumption: caller-side authorization is separate from role trust.
  Mark the trust side unverified unless separately attested by the owner.
- PassRole: compare authorized and out-of-scope service contexts as policy
  decisions only. An IAM result does not establish an end-to-end path.

The AWS custom-policy simulator cannot establish all of these. Unsupported,
unavailable and differing results must be reported separately. The existing
27 cases do not independently validate organization policy enforcement.

Provider support: AWS snapshot analysis and the documented subset of read-only
collectors are implemented, with offline tests; live agreement, complete inventory
and long-session renewal remain unverified. Azure and Google Cloud implement
limited inventory and seven checks with supplied responses. Neither has AWS
permission or path parity. See LIMITATIONS.md for omitted services and context.
