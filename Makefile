.PHONY: install build demo serve smoke test test-app test-postgres test-e2e lint lint-python types audit secrets image image-test check fixtures clean
IMAGE = cloud-security-platform:0.2.0a1
GITLEAKS = ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
DEV = CSPM_ENVIRONMENT=development

install:  ## Python and Node dependencies, exactly as locked
	uv sync --frozen --all-extras
	npm --prefix frontend ci

build:  ## Production build of the user interface
	npm --prefix frontend run build

demo: build  ## Development database with the fictional organisation
	$(DEV) uv run cspm migrate
	$(DEV) uv run cspm create-admin admin --generate
	$(DEV) uv run cspm seed-demo

smoke:  ## The installed program with an empty database in a temporary directory
	scripts/smoke.sh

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

lint: lint-python types  ## Style and types of both languages
	npm --prefix frontend run typecheck

lint-python:
	uv run ruff check .
	uv run ruff format --check .

types:
	uv run mypy

audit:
	uv run bandit -q -r backend collectors analyzers attack_paths -c pyproject.toml -ll
	uv export --frozen --all-extras --no-emit-project --no-hashes -q -o .requirements.txt
	uv run pip-audit --no-deps --disable-pip -r .requirements.txt
	npm --prefix frontend audit
	rm -f .requirements.txt

secrets:  ## Search the files and the whole git history for secrets
	docker run --rm --network none -v $(CURDIR):/repo:ro $(GITLEAKS) git /repo --redact --no-banner

image:
	docker build -t $(IMAGE) .

image-test: image  ## Start the image as Compose does, without network, and check its restrictions
	scripts/image_test.sh $(IMAGE)

check: lint test audit

fixtures:  ## Write the demo snapshots again from scripts/build_fixtures.py
	uv run python scripts/build_fixtures.py

clean:
	rm -rf frontend/dist .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov
