# Usage

[DEMO](DEMO.md) shows the same pages with the fictional organisation. This page follows the work with real data.

## 1. Get data

| Source | How |
|---|---|
| Real AWS accounts | An administrator adds them in *Cloud accounts* ([INSTALLATION](INSTALLATION.md#scanning-aws)). An analyst starts *Scans*, *New scan*, *Read cloud accounts* |
| Snapshot file | *Scans*, *New scan*, or `uv run cspm import --help` |
| Prowler, Cloud Custodian | *Imports* on an existing scan |

Scan all accounts of an organisation together. Paths across accounts and the effect of control policies are found only then.

## 2. Check what the scan could not see

Open *Coverage* before anything else. It lists reads that failed, steps that a control stopped, and escalation techniques the product does not evaluate.
A gap with the code `SessionLost` means that the credentials ended during the scan and the rest was not read: scan again.

An empty list of paths together with many gaps says nothing about your security.

## 3. Work on paths

1. *Choke points* shows which change closes the most path risk. Every number there was computed again on a changed copy.
2. Open a path to see why it exists. Each step names the policy statement or rule behind it.
   **Validated** means the configuration permits it, **conditional** names what else must hold, **theoretical** needs a flaw or credentials.
3. *What-if* combines changes. Read the note about the possible effect on legitimate use.
4. Apply the change yourself, with your usual review. The product shows CLI and Terraform text; it cannot apply anything.
5. *Track remediation*. The next scan confirms or reopens the item.

If a note says that the search reached its limits, more routes exist than are listed. The listed ones are the strongest and shortest. After fixing them, scan again.

## 4. Questions about access

*IAM explorer* answers who can do an action on a resource, and why each principal can or cannot.

## 5. Priorities

Sensitivity comes from tags and names. Correct it on the page of a resource; the risk of all paths is computed again.
Findings on a path rank above the same finding elsewhere.

## Roles

| Role | May |
|---|---|
| viewer | read everything, download reports |
| analyst | also scan, import, set sensitivity, track remediation |
| administrator | also manage users and cloud accounts, delete scans, read the audit log |
