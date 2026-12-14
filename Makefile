.PHONY: up down logs test lint bench verify

PYTHON := backend/.venv/Scripts/python.exe
ifeq ($(OS),Windows_NT)
	NPM := npm.cmd
else
	PYTHON := backend/.venv/bin/python
	NPM := npm
endif

up:
	docker compose up -d --build

down:
	docker compose down -v

logs:
	docker compose logs -f --tail=100

test:
	cd backend && ../$(PYTHON) -m pytest -v

lint:
	$(PYTHON) -m py_compile backend/app/main.py backend/app/config.py backend/app/cache.py backend/app/schemas.py backend/app/db/models.py backend/app/db/session.py backend/app/db/seed.py backend/app/cspm/auditor.py cli/cloud_bench.py
	$(NPM) --prefix frontend run build

bench:
	$(PYTHON) cli/cloud_bench.py --url http://localhost:8000 --output benchmarks/latest_results.md

verify: lint test
	docker compose config -q
	@echo "CloudGuard verification complete."
