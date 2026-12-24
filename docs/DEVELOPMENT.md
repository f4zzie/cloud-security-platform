# Development

```sh
uv sync --frozen --all-extras
npm --prefix frontend ci
export CSPM_ENVIRONMENT=development
uv run cspm migrate && uv run cspm create-admin admin && uv run cspm seed-demo
uv run cspm serve                    # API on 8102
npm --prefix frontend run dev        # in a second terminal: user interface on 5102, forwards /api to 8102
```

Run `make lint test` before a change is finished. [TESTING](TESTING.md) lists the slower suites, [ARCHITECTURE](ARCHITECTURE.md) the modules.

## Rules

- `analyzers` and `attack_paths` know neither database, HTTP nor a cloud library. Routes contain no logic.
- "Not readable" is never the same as "absent". Use `asset.is_unknown(field)`; a check returns `unknown`, an edge becomes conditional.
- Every edge needs evidence. A step that a control stops is recorded with `Workbench.block`, not dropped.
- "Validated" refers to configuration. Do not describe a path as exploitable.

## Adding things

**A check.** Write a function with `@check(...)` in `analyzers/checks/`. List every configuration field it uses in `reads` and every
asset type whose listing must be complete in `needs_types`; the framework then answers `unknown` by itself. Add a passing, a failing and an unknown case
in `tests/unit/checks`, and run `uv run python scripts/build_catalogue.py`.

**An escalation technique.** Add it to `attack_paths/escalation.py` with permissions, prerequisites and a reference. Test it with and without each
prerequisite.

**An AWS read.** Add the operation and its IAM action to `READ_OPERATIONS` in `collectors/aws/guard.py`; the scanner policy in
`collectors/policies` must match and a test says so if it does not. Operations that return secrets or customer data are not accepted.

**A fix.** Add it to `attack_paths/fixes.py` and its effect on the snapshot to `attack_paths/whatif.py`.

**The demo organisation.** Change `scripts/build_fixtures.py` and run `make fixtures`. Numbers in [DEMO](DEMO.md) and the screenshots change with it.

**A database change.** See [DATABASE](DATABASE.md).
