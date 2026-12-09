# Releasing and build notes

This page is for maintainers. Releases are published to [PyPI](https://pypi.org/project/netbox-dns-inventory/) by
GitHub Actions (`.github/workflows/publish-pypi.yml`) when a GitHub release is published; nobody uploads packages by
hand, and no PyPI API token or password exists for the project.

## Automated publishing

| Setting | Value |
| --- | --- |
| PyPI project | `netbox-dns-inventory` |
| Trusted Publisher | GitHub, owner `muratbulat`, repository `netbox-dns-inventory`, workflow `publish-pypi.yml`, environment `pypi` |
| GitHub environment | `pypi`, deployments allowed only from tags matching `v*` |

The workflow has four jobs:

1. **verify** (on the tagged commit): refuses a tag that is not on `main`; compares `__version__`, the `CHANGELOG.md`
   section, the tag and the release's pre-release flag after PEP 440 normalization (`v1.0.0-rc1` = `1.0.0rc1` and must
   be a pre-release; `v1.0.0` = `1.0.0` and must not be); builds the wheel and sdist once; runs `twine check --strict`
   and `scripts/verify_release.py package` (name, version, metadata, entry points, templates, static files,
   migrations, compiled and source Turkish catalogs, provider schemas, licences, wheel and sdist agree, no development
   files or credential-like content); writes the CycloneDX SBOM of that wheel and `SHA256SUMS`.
2. **ci**: the whole CI workflow (`ci.yaml`, called as a reusable workflow) on those artifacts: lint, format, mypy,
   gitleaks on the full history, bandit, pip-audit (package and installed dependency tree), unit tests with coverage gates, the
   MkDocs build, and the NetBox matrix (4.7.7 with PostgreSQL 15 and 17, 4.7.6 with PostgreSQL 17) with the **release
   wheel installed non-editable**: `makemigrations --check`, the full test suite (REST, GraphQL, permissions,
   translations), the OpenAPI schema with `--fail-on-warn`, and the GraphQL schema export. The packaging job also
   installs the wheel into a clean virtual environment, checks the manifest and the SBOM, rebuilds twice
   (reproducibility) and requires the release wheel to be byte-identical to its rebuild. The NetBox `main` lane is
   informational and does not block.
3. **publish** (release events only, environment `pypi`, the only job with `id-token: write`): uploads exactly the
   verified files with `pypa/gh-action-pypi-publish` through Trusted Publishing, with PEP 740 attestations. PyPI
   refuses to overwrite an existing version, so a version can be published once.
4. **release-assets**: attaches the wheel, the sdist, the SBOM and `SHA256SUMS` to the GitHub release.

A manual run (**Actions > Publish PyPI package > Run workflow**) runs jobs 1 and 2 and never publishes: use it on
`main` before cutting a release. All third-party actions are pinned to full commit SHAs (Dependabot proposes updates).

Attestations are signed with Sigstore: the signing identity names this repository and workflow, and it is recorded in
Sigstore's public transparency log and shown on PyPI, like the Trusted Publisher itself.

### One-time setup

1. GitHub: the environment `pypi` (**Settings > Environments**) with a deployment rule that allows only tags matching
   `v*`.
2. PyPI: as long as the project does not exist, a *pending* publisher on <https://pypi.org/manage/account/publishing/>
   with the values in the table above; it creates the project at the first upload and becomes a normal publisher.
   Afterwards it is managed under the project's **Settings > Publishing**.

### Cutting a release

1. Merge the release changes into `main` through a pull request (version in `netbox_dns_inventory/__init__.py`,
   `CHANGELOG.md` section, `COMPATIBILITY.md`); wait for CI.
2. Optionally run the publishing workflow manually on `main`.
3. Create the release on `main`, which creates the tag:
   `gh release create vX.Y.Z --target main --latest --title "vX.Y.Z" --notes-file <notes>`. A pre-release version
   (for example `X.Y.Zrc1`, tag `vX.Y.Z-rc1`) needs `--prerelease`; the workflow fails if the flag and the version
   disagree. A signed tag created and pushed beforehand (`git tag -s vX.Y.Z`) is used as is.
4. Watch the run (`gh run watch`); the package appears on <https://pypi.org/project/netbox-dns-inventory/>.
5. Check the installation from PyPI in a clean virtual environment: `pip install "netbox-dns-inventory==<version>"`.

If the run fails before **publish**, fix the problem on `main`; the release and tag then point to the wrong commit,
so delete both (`gh release delete <tag> --cleanup-tag`) and create them again. Never reuse a version that reached
PyPI: bump the version instead (for example `1.0.1`).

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

`make check-dist` also runs `make verify-dist` (`scripts/verify_release.py versions` and `package`), and
`make sbom-only` writes the SBOM of the wheel already in `dist/`. The Makefile reads tools from `.venv/bin/`; CI runs
`make BIN= ...` with the tools on `PATH`. The same targets run in the CI job "Build, SBOM and release checks" on every
pull request; there the job validates generation only and uploads no artifact.

The SBOM is generated from a scratch virtual environment with the wheel installed (plain install, no extras), so it
lists the package and the dependencies pip resolved at that time (dnspython, idna, pypsrp and their dependencies). It
describes the resolved environment of the build, not NetBox itself. The release workflow attaches it to the GitHub
release as `netbox_dns_inventory-<version>.cdx.json`; locally, `make sbom SCRATCH=<prefix>` writes `<prefix>-sbom.json`
(the default prefix is `.build/dnsinv` in the checkout).

## Reproducible builds

`SOURCE_DATE_EPOCH` fixes the timestamps inside the artifacts; the Makefile sets it from the last commit
(`git log -1 --format=%ct`). With the same commit, the same build backend version (the build requires `setuptools>=77.0.3`, which is not an exact
pin, so record the version used) and the same `SOURCE_DATE_EPOCH`:

* the **wheel** is byte-identical between builds (checked by `make reproducible`, which prints its SHA-256);
* the **sdist** has identical members and contents, but the tar and gzip headers carry the modification times of the
  working tree and the build time, which setuptools does not normalize. Compare sdists by content, or repack them with
  `tar --sort=name --mtime=@$SOURCE_DATE_EPOCH --owner=0 --group=0 --numeric-owner` and `gzip -n` if you need a stable
  checksum.

Build from a clean checkout of the tag. The compiled Turkish catalog (`django.mo`) is committed and shipped, because
NetBox's `compilemessages` does not reach packages in site-packages; `test_i18n` fails when it is stale.

## Release checklist

1. `make release-checks`, the full test run on NetBox 4.7.x with PostgreSQL 15 and 17, and `make openapi`.
2. Privacy check (`/privacy-check`) and gitleaks on the full history.
3. Update `CHANGELOG.md`, `COMPATIBILITY.md` and the documentation; confirm the Turkish catalog is complete (`make i18n`).
4. Upgrade test from the previous build on a populated database, then an install of the wheel into a clean NetBox,
   then migration reversal ([Upgrading](upgrading.md#verified-upgrade-and-rollback-paths)). Do it outside the lab
   database: a copy of the NetBox release in a scratch directory, its own virtual environment and throwaway PostgreSQL
   and Redis containers on non-default ports; install the wheels non-editable, `--force-reinstall --no-deps` when the
   version number is unchanged, and compare row counts and content checksums before and after `migrate`.
5. Create the GitHub release on `main` (see [Cutting a release](#cutting-a-release)); the workflow builds, verifies,
   publishes and attaches wheel, sdist, SBOM and checksums. Nothing is uploaded by hand.
