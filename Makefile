.PHONY: install build demo serve test test-app test-postgres test-e2e lint audit check fixtures clean
DEV = CSPM_ENVIRONMENT=development

install:  ## Python and Node dependencies, exactly as locked
	uv sync --frozen
	npm --prefix frontend ci

build:  ## Production build of the user interface
	npm --prefix frontend run build

demo: build  ## Development database with the fictional organisation
	$(DEV) uv run cspm migrate
	$(DEV) uv run cspm create-admin admin --generate
	$(DEV) uv run cspm seed-demo

serve:
	$(DEV) uv run cspm serve

test:  ## Everything except PostgreSQL and the browser
	uv run pytest tests --ignore tests/e2e
	npm --prefix frontend test

test-app:
	uv run pytest tests/app

test-postgres:  ## Needs CSPM_TEST_POSTGRES_URL, see docs/TESTING.md
	uv run pytest tests/app -m postgres

test-e2e: build  ## Needs a browser, see docs/TESTING.md
	uv run pytest tests/e2e

lint:
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy
	npm --prefix frontend run typecheck

audit:
	uv run bandit -q -r backend collectors analyzers attack_paths -c pyproject.toml -ll
	uv export --frozen --all-extras --no-emit-project --no-hashes -q -o .requirements.txt
	uv run pip-audit --no-deps --disable-pip -r .requirements.txt
	npm --prefix frontend audit
	rm -f .requirements.txt

check: lint test audit

fixtures:  ## Write the demo snapshots again from scripts/build_fixtures.py
	uv run python scripts/build_fixtures.py

clean:
	rm -rf frontend/dist .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov
