# Tools come from the development environment (.venv); CI installs them on PATH and runs `make BIN= <target>`.
BIN ?= .venv/bin/
NETBOX_ROOT ?= /opt/netbox
PY := $(NETBOX_ROOT)/venv/bin/python
# Test settings module for the NetBox test run (a copy of NetBox's configuration is enough).
NETBOX_CONFIGURATION ?= netbox.configuration_testing
DIST ?= dist
# Scratch files (docs site, OpenAPI schema, SBOM environment) live in the ignored .build/ directory of the checkout;
# CI passes its own SCRATCH. Absolute, because some targets change directory.
SCRATCH ?= $(CURDIR)/.build/dnsinv
$(shell mkdir -p $(dir $(SCRATCH)))
# Reproducible builds: timestamps inside the artifacts come from the last commit.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 315532800)
export SOURCE_DATE_EPOCH

.PHONY: lint format typecheck test docs i18n openapi build check-dist check-manifest sbom sbom-only reproducible verify-dist release-checks pre-commit clean bench
lint:
	$(BIN)ruff check .
	$(BIN)ruff format --check .

format:
	$(BIN)ruff check --fix .
	$(BIN)ruff format .

typecheck:
	$(BIN)mypy

test:
	cd $(NETBOX_ROOT)/netbox && NETBOX_CONFIGURATION=$(NETBOX_CONFIGURATION) $(PY) manage.py test netbox_dns_inventory --keepdb

# Translation gate: the Turkish catalog must contain every translatable string, with no empty or fuzzy entry
# (needs GNU gettext: apt-get install gettext). Runs inside the NetBox test run as well.
i18n:
	cd $(NETBOX_ROOT)/netbox && NETBOX_CONFIGURATION=$(NETBOX_CONFIGURATION) $(PY) manage.py test netbox_dns_inventory.tests.test_i18n --keepdb
	msgfmt --check --check-format -o /dev/null netbox_dns_inventory/locale/tr/LC_MESSAGES/django.po

# OpenAPI: NetBox's complete schema must validate. Warnings from NetBox core or other plugins are not ours; the test
# netbox_dns_inventory.tests.test_openapi fails on every warning or error of the plugin's own endpoints.
openapi:
	cd $(NETBOX_ROOT)/netbox && NETBOX_CONFIGURATION=$(NETBOX_CONFIGURATION) $(PY) manage.py spectacular --validate --file $(SCRATCH)-openapi.yaml
	cd $(NETBOX_ROOT)/netbox && NETBOX_CONFIGURATION=$(NETBOX_CONFIGURATION) $(PY) manage.py test netbox_dns_inventory.tests.test_openapi --keepdb

docs:
	NO_MKDOCS_2_WARNING=1 $(BIN)mkdocs build --strict --site-dir $(SCRATCH)-site

# Wheel and sdist (not published). The wheel is bit-for-bit reproducible for the same commit and SOURCE_DATE_EPOCH.
build:
	rm -rf $(DIST) build
	$(BIN)python -m build --outdir $(DIST)
	rm -rf build *.egg-info

check-dist: build
	$(BIN)twine check --strict $(DIST)/*
	$(MAKE) verify-dist

# Name, version, metadata, required runtime files (templates, static, migrations, catalogs, schemas) and no
# development artifacts or credential-like content in the wheel and the sdist (scripts/verify_release.py).
verify-dist:
	$(BIN)python scripts/verify_release.py versions
	$(BIN)python scripts/verify_release.py package $(DIST)/*.whl $(DIST)/*.tar.gz

# The sdist must contain every file under version control that belongs to the package (run on a clean checkout).
check-manifest:
	$(BIN)check-manifest

# CycloneDX SBOM of the installed wheel and its dependencies, generated from a scratch virtual environment.
# sbom-only uses the wheel already in $(DIST) (the release workflow describes the exact wheel it publishes).
sbom: build sbom-only

sbom-only:
	rm -rf $(SCRATCH)-sbom-env
	python3 -m venv $(SCRATCH)-sbom-env
	$(SCRATCH)-sbom-env/bin/pip install --quiet $$(ls $(DIST)/*.whl)'[windows]'
	$(BIN)cyclonedx-py environment --pyproject pyproject.toml --output-reproducible --validate \
		--of JSON -o $(SCRATCH)-sbom.json $(SCRATCH)-sbom-env/bin/python
	python3 -c "import json,sys; bom=json.load(open('$(SCRATCH)-sbom.json')); assert bom['bomFormat']=='CycloneDX'; print('SBOM: %d components' % len(bom['components']))"

# Build twice and compare: the wheel must be identical; the sdist is compared by content (tar and gzip headers carry
# file modification times, which setuptools does not normalize).
reproducible:
	$(BIN)python scripts/check_reproducible.py

release-checks: lint typecheck i18n check-dist check-manifest docs

pre-commit:
	pre-commit run --all-files

clean:
	rm -rf *.egg-info dist build .build site .coverage* htmlcov

# Opt-in benchmark (10k to 1M records, one fresh test database per size); see docs/benchmarks.md.
# Example: make bench DNSINV_BENCH_SIZES=10000,50000
bench:
	tests/perf/run_bench.sh
