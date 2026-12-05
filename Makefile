.PHONY: install run test lab evaluate select-model migrate dev-env docker-up docker-down secrets lint

install:
	pip install -e ".[dev]"

run:
	uvicorn ctfte.api.app:create_app --factory --reload --port 8000

test:
	pytest

lab:
	ctfte lab-demo --out out/demo

evaluate:
	ctfte lab-evaluate --out reports

select-model:
	ctfte lab-select-model --out reports

migrate:
	ctfte db-upgrade

lint:
	ruff check src tests

# Creates .env with fresh random secrets for local development. Refuses to overwrite an existing file.
dev-env:
	@test ! -e .env || (echo ".env already exists; refusing to overwrite" && exit 1)
	@grep -v '^# CTFTE_\(API_KEY_PEPPER\|BOOTSTRAP_ADMIN_KEY\|EVIDENCE_SIGNING_KEY_B64\|DB_PASSWORD\)' .env.example > .env
	@python scripts/generate_secrets.py --env >> .env
	@chmod 600 .env
	@echo "created .env (mode 600) with random development secrets; the admin API key is CTFTE_BOOTSTRAP_ADMIN_KEY"

secrets:
	python scripts/generate_secrets.py

docker-up: secrets
	docker compose up --build -d

docker-down:
	docker compose down
