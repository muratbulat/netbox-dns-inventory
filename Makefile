NETBOX_ROOT ?= /opt/netbox
PY := $(NETBOX_ROOT)/venv/bin/python

.PHONY: lint format typecheck test docs pre-commit clean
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
