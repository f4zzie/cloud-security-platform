# API

All routes start with `/api/v1` and speak JSON, except uploads (`multipart/form-data`) and reports. The user interface uses the same routes.

## Sessions

`POST /auth/login` with `username` and `password` sets the cookie `cspm_session` and returns `csrf_token`. Requests that
change something must send it in the header `X-CSRF-Token`. There are no API keys.

```sh
api=http://127.0.0.1:8102/api/v1
token=$(curl -s -c jar -H 'Content-Type: application/json' -d '{"username": "admin", "password": "..."}' $api/auth/login \
        | python3 -c 'import json, sys; print(json.load(sys.stdin)["csrf_token"])')
curl -s -b jar "$api/scans/2/paths?assurance=VALIDATED&limit=5"
curl -s -b jar -H "X-CSRF-Token: $token" -H 'Content-Type: application/json' -d '{"kind": "demo", "snapshot": "meridian-week-1"}' $api/scans
```

## Lists and errors

Lists return `items` and usually `total`, and take `limit` (at most 200) and `offset`. Errors have one shape:

```json
{"error": {"code": "invalid", "message": "...", "details": null, "request_id": "..."}}
```

Status codes: 401 not logged in, 403 role or CSRF, 404, 409 conflict with the present state, 413 too large, 422 invalid input,
429 too many failed logins. The request id is also in the header `X-Request-ID` and in the log.

Scans and analyses run in the background: `POST /scans` answers 202, and `GET /scans/{scan_id}` shows `status` and `analysis_status`.

## Routes

The role is the lowest one that may call the route. `viewer` < `analyst` < `admin`.

| Method | Path | Role | |
|---|---|---|---|
| GET | `/health` | none | Database reachable |
| POST | `/auth/login` | none | Log in |
| GET | `/auth/session` | viewer | Current user and CSRF token |
| POST | `/auth/logout` | viewer | End the session |
| POST | `/auth/password` | viewer | Change the own password: `current_password`, `new_password`. Ends all other sessions |
| GET | `/users` | admin | All users |
| POST | `/users` | admin | Add a user: `username`, `password`, `role` |
| PATCH | `/users/{user_id}` | admin | Change `role`, `is_active` or `password`. Ends the user's sessions |
| GET | `/audit` | admin | Audit log. `q`, `outcome` |
| GET | `/system` | viewer | Version, installed providers, limits, demo snapshots |
| GET | `/checks` | viewer | Catalogue of checks |
| GET | `/techniques` | viewer | Catalogue of escalation techniques |
| GET | `/accounts` | viewer | Configured cloud accounts |
| GET | `/accounts/scanner-policy` | viewer | IAM policy for the scanner role |
| POST | `/accounts` | admin | Add an account: `provider`, `reference`, `name`, `environment`, `profile`, `role_arn`, `external_id`, `regions` |
| PUT | `/accounts/{account_id}` | admin | Change an account. A missing `external_id` keeps the stored one |
| DELETE | `/accounts/{account_id}` | admin | Remove an account |
| GET | `/scans` | viewer | Scans, newest first |
| POST | `/scans` | analyst | Start a scan: `{"kind": "demo", "snapshot": ...}` or `{"kind": "live", "accounts": [ids], "last_accessed": false, "prowler": false}` |
| POST | `/scans/upload` | analyst | Upload a snapshot: multipart `file`, `label` |
| GET | `/scans/{scan_id}` | viewer | One scan with status and summary |
| DELETE | `/scans/{scan_id}` | admin | Delete a scan and its results |
| POST | `/scans/{scan_id}/analyse` | analyst | Analyse the stored snapshot again |
| GET | `/scans/{scan_id}/snapshot` | analyst | Download the snapshot as JSON |
| GET | `/scans/{scan_id}/overview` | viewer | Figures for the overview page |
| GET | `/scans/{scan_id}/gaps` | viewer | Coverage gaps |
| GET | `/scans/{scan_id}/assets` | viewer | Inventory. `q`, `type`, `account_id` |
| GET | `/scans/{scan_id}/asset` | viewer | One resource: `asset_id` |
| GET | `/scans/{scan_id}/findings` | viewer | Findings. `q`, `status`, `severity`, `check_id`, `account_id` |
| GET | `/scans/{scan_id}/findings/{fingerprint}` | viewer | One finding with evidence, risk factors and remediation |
| GET | `/scans/{scan_id}/paths` | viewer | Attack paths. `q`, `severity`, `assurance`, `start`, `target`, `asset_id` |
| GET | `/scans/{scan_id}/paths/{key}` | viewer | One path with steps, evidence and fixes |
| GET | `/scans/{scan_id}/graph` | viewer | Nodes and edges of the matching paths with the highest risk, `limit` at most 60 |
| GET | `/scans/{scan_id}/blocked` | viewer | Steps stopped by a guardrail |
| GET | `/scans/{scan_id}/choke-points` | viewer | Verified ranking of fixes and the sequence |
| GET | `/scans/{scan_id}/fixes` | viewer | All fixes that steps of paths propose |
| POST | `/scans/{scan_id}/what-if` | viewer | Effect of `fixes` (1 to 20 ids). Changes nothing |
| GET | `/scans/{scan_id}/iam/principals` | viewer | Users and roles for the explorer |
| GET | `/scans/{scan_id}/iam/check` | viewer | Decision for `principal`, `action`, `resource` with the statements behind it |
| GET | `/scans/{scan_id}/iam/who-can` | viewer | Who can do `action` on `resource` |
| GET | `/scans/{scan_id}/history` | viewer | Differences to an earlier scan of the same accounts, `before` (default: the previous one) |
| GET | `/scans/{scan_id}/trend` | viewer | Figures of all scans of the same accounts |
| GET | `/scans/{scan_id}/report` | viewer | Report. `format` html, json or csv; `kind` paths, findings or assets for csv |
| POST | `/imports/prowler` | analyst | Import OCSF JSON: multipart `file` |
| POST | `/imports/custodian` | analyst | Import one policy run: multipart `metadata`, `resources` |
| GET | `/external-findings` | viewer | Imported results. `q`, `source`, `status`, `relation`, `scan_id` |
| GET | `/overrides` | viewer | Sensitivity and criticality set by users |
| PUT | `/overrides` | analyst | Set `sensitivity` and `criticality` of `asset_id`, with `note` |
| DELETE | `/overrides` | analyst | Remove the override of `asset_id` |
| GET | `/remediation` | viewer | Tracked items. `scope`, `status` |
| POST | `/remediation` | analyst | Track a finding or path: `scan_id`, `kind`, `key`, `assignee`, `note` |
| GET | `/remediation/{item_id}` | viewer | One item with its history |
| PATCH | `/remediation/{item_id}` | analyst | Change `status`, `assignee`, `accepted_until`, `note`. `accepted_risk` needs a date within a year and a reason |
