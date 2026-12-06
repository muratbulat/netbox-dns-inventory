# Releasing and build notes

This page is for maintainers. Nothing here publishes anything: uploading to a package index and signing tags are
manual steps of the maintainer.

## Versioning and changelog

[Semantic Versioning](https://semver.org/); the version is `__version__` in `netbox_dns_inventory/__init__.py`.
`CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/): collect entries under `Unreleased`,
and rename the section to the version and date when releasing. `COMPATIBILITY.md` lists the supported NetBox, Python
and PostgreSQL versions; update it together with `min_version`/`max_version` of the plugin configuration.

## Build artifacts

```bash
uv pip install -p .venv 'build==1.6.1' 'twine==7.0.0' 'check-manifest==0.51' 'cyclonedx-bom==9.0.2'   # or: pip install -e '.[dev]'
make check-dist        # wheel + sdist in dist/, then twine check --strict
make check-manifest    # every tracked file that belongs to the package is in the sdist
make sbom              # CycloneDX SBOM of the wheel and its dependencies (JSON, spec 1.6), validated
make reproducible      # two builds compared
make release-checks    # lint, types, i18n, dist, manifest, docs
```

The Makefile reads tools from `.venv/bin/`; CI runs `make BIN= ...` with the tools on `PATH`. The same targets run in
the CI job "Build, SBOM and release checks" on every pull request; the job validates generation only and uploads no
artifact.

The SBOM is generated from a scratch virtual environment with the wheel installed (extra `windows` included), so it
lists the package and the dependencies pip resolved at that time (dnspython, idna, pypsrp and their dependencies). It
describes the resolved environment of the build, not NetBox itself. Attach the SBOM to the release from
`make sbom SCRATCH=<prefix>` (the file is `<prefix>-sbom.json`; the default prefix is `.build/dnsinv` in the checkout).

## Reproducible builds

`SOURCE_DATE_EPOCH` fixes the timestamps inside the artifacts; the Makefile sets it from the last commit
(`git log -1 --format=%ct`). With the same commit, the same build backend version (the build requires `setuptools>=77.0.3`, which is not an exact
pin, so record the version used) and the same `SOURCE_DATE_EPOCH`:

* the **wheel** is byte-identical between builds (checked by `make reproducible`, which prints its SHA-256);
* the **sdist** has identical members and contents, but the tar and gzip headers carry the modification times of the
  working tree and the build time, which setuptools does not normalize. Compare sdists by content, or repack them with
  `tar --sort=name --mtime=@$SOURCE_DATE_EPOCH --owner=0 --group=0 --numeric-owner` and `gzip -n` if you need a stable
  checksum.

Build from a clean checkout of the tag. Compiled catalogs (`*.mo`) are not committed and not shipped; NetBox compiles
the `.po` file in `upgrade.sh`.

## Release checklist

1. `make release-checks`, the full test run on NetBox 4.7.x with PostgreSQL 15 and 17, and `make openapi`.
2. Privacy check (`/privacy-check`) and gitleaks on the full history.
3. Update `CHANGELOG.md`, `COMPATIBILITY.md` and the documentation; confirm the Turkish catalog is complete (`make i18n`).
4. Upgrade test from the previous build on a populated database, then an install of the wheel into a clean NetBox,
   then migration reversal ([Upgrading](upgrading.md#verified-upgrade-and-rollback-paths)). Do it outside the lab
   database: a copy of the NetBox release in a scratch directory, its own virtual environment and throwaway PostgreSQL
   and Redis containers on non-default ports; install the wheels non-editable, `--force-reinstall --no-deps` when the
   version number is unchanged, and compare row counts and content checksums before and after `migrate`.
5. Tag (`vX.Y.Z`, signed by the maintainer), build from the tag, attach wheel, sdist, SBOM and checksums.
6. Upload to the package index only after the above (manual).
