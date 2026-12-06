NETBOX_ROOT ?= /opt/netbox
PY := $(NETBOX_ROOT)/venv/bin/python

.PHONY: lint format typecheck test docs pre-commit clean bench
lint:
	ruff check .
	ruff format --check .

format:
	ruff check --fix .
	ruff format .

typecheck:
	.venv/bin/mypy

test:
	cd $(NETBOX_ROOT)/netbox && $(PY) manage.py test netbox_dns_inventory --keepdb

docs:
	.venv/bin/mkdocs build --strict --site-dir /tmp/netbox-dns-inventory-site

pre-commit:
	pre-commit run --all-files

clean:
	rm -rf *.egg-info dist build site .coverage* htmlcov

# Opt-in benchmark (10k to 1M records, one fresh test database per size); see docs/benchmarks.md.
# Example: make bench DNSINV_BENCH_SIZES=10000,50000
bench:
	tests/perf/run_bench.sh
