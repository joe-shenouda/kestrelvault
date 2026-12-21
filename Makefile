PYTHON ?= .venv/bin/python
PIP ?= .venv/bin/pip
KV_ANALYZER_URL ?= http://localhost:8000

.PHONY: setup up down manifests verify test compile docs docs-check autofix all

setup:
	python3 -m venv .venv
	$(PIP) install -r requirements-dev.txt

up:
	docker compose up -d --build

down:
	docker compose down

manifests:
	$(PYTHON) tools/kv_check_manifests.py

verify:
	$(PYTHON) tools/kv_verify.py --analyzer-url "$(KV_ANALYZER_URL)" --strict --report deploy/reports/validation.json

test:
	$(PYTHON) tools/kv_test_runner.py --analyzer-url "$(KV_ANALYZER_URL)"

compile:
	$(PYTHON) tools/compile_sentinel.py
	$(PYTHON) tools/compile_defender_xdr.py

docs:
	$(PYTHON) tools/build_docs.py

docs-check:
	$(PYTHON) tools/build_docs.py --check

autofix:
	$(PYTHON) tools/kv_autofix_dispatch.py --analyzer-url "$(KV_ANALYZER_URL)" --out build/repair_queue.json

all: up manifests verify test compile docs
