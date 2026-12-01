PYTHON ?= .venv/bin/python
IMAGE ?= dhcp-relay-lab:latest

.PHONY: help venv test selftest demo up down logs ps clean

help:
	@echo "make venv      create .venv and install requirements (needs pip or the bootstrap helper)"
	@echo "make test      unit + end-to-end tests (loopback, no Docker)"
	@echo "make selftest  loopback concurrency / re-bind self-test with a JSON report"
	@echo "make demo      run all three roles as local HTTP services (no Docker)"
	@echo "make up        docker compose up --build"
	@echo "make down      docker compose down"
	@echo "make logs      docker compose logs -f"
	@echo "make ps        docker compose ps"

venv:
	python3 -m venv .venv
	.venv/bin/python -m pip install -r requirements.txt

test:
	$(PYTHON) -m unittest discover -s tests -t . -v

selftest:
	$(PYTHON) -m dhcpy.lab_selftest --json selftest-report.json

demo:
	$(PYTHON) -m dhcpy.lab_demo

up:
	docker compose up --build -d

down:
	docker compose down -v

logs:
	docker compose logs -f

ps:
	docker compose ps

clean:
	rm -f selftest-report.json
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
