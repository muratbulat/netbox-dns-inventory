"""Release checks for the publishing workflow (and for maintainers before tagging).

``versions``: the package version (``__version__``), the changelog and, for a release, the Git tag and the release's
pre-release flag agree. Versions are compared after PEP 440 normalization, so the tag ``v1.0.0-rc1`` matches the
package version ``1.0.0rc1`` and the changelog heading ``[1.0.0-rc1]``.

``package``: the wheel and the sdist carry the expected name, version and metadata, contain everything the plugin
needs at run time (templates, static files, migrations, the compiled and source translation catalogs, provider schemas,
licences), ship the same package files, and contain no development artifacts or credential-like content.

Usage::

    python scripts/verify_release.py versions [--tag v1.0.0 --prerelease false]
    python scripts/verify_release.py package dist/*.whl dist/*.tar.gz
    python scripts/verify_release.py version

Needs only ``packaging`` (installed with ``build``).
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import gettext
import io
import re
import sys
import tarfile
import zipfile
from email.parser import Parser
from pathlib import Path

from packaging.utils import canonicalize_name, parse_sdist_filename, parse_wheel_filename
from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parent.parent
PROJECT = "netbox-dns-inventory"
PACKAGE = "netbox_dns_inventory"
PROVIDERS = ("axfr", "file_import", "windows_dns")
# Libraries of the built-in providers (axfr and file_import: dnspython; windows_dns: pypsrp).
CORE_DEPENDENCIES = ("dnspython", "pypsrp")

# Package files that must be present (relative to the package directory); globs need at least one match.
REQUIRED = (
    "__init__.py",
    "migrations/0001_initial.py",
    "templates/netbox_dns_inventory/*.html",
    "static/netbox_dns_inventory/*",
    "locale/tr/LC_MESSAGES/django.po",
    "locale/tr/LC_MESSAGES/django.mo",
    "providers/schemas/plugin-json-v1.schema.json",
)
# Paths that must never be in a distribution (matched against every member path and each of its components).
FORBIDDEN_PATHS = (
    ".git",
    ".github",
    ".claude",
    ".local",
    ".venv",
    ".build",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    ".mcp.json",
    "*.local.*",
    ".env",
    ".env.*",
    "*.env",
    "__pycache__",
    "*.pyc",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.keytab",
    "id_rsa*",
    "*.sqlite3",
    "*.log",
    "configuration.py",
)
# Credential-like content (same families as the CI secret scan; gitleaks covers the repository history).
SECRET_PATTERNS = re.compile(
    rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    rb"|\bgh[pousr]_[A-Za-z0-9]{36,}"
    rb"|\bgithub_pat_[A-Za-z0-9_]{40,}"
    rb"|\bpypi-AgE[A-Za-z0-9_-]{50,}"
    rb"|\bAKIA[0-9A-Z]{16}\b"
    rb"|\bxox[abpr]-[A-Za-z0-9-]{10,}"
)
MIN_TRANSLATIONS = 100


class CheckError(Exception):
    """A release check failed."""


def package_version(root: Path = ROOT) -> Version:
    tree = ast.parse((root / PACKAGE / "__init__.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__version__" for target in node.targets
        ):
            return Version(ast.literal_eval(node.value))
    raise CheckError(f"__version__ not found in {PACKAGE}/__init__.py")


def changelog_versions(text: str) -> list[Version]:
    found = []
    for label in re.findall(r"^## \[([^\]]+)\]", text, flags=re.MULTILINE):
        try:
            found.append(Version(label))
        except InvalidVersion:  # "Unreleased"
            continue
    return found


def check_versions(version: Version, changelog: str, tag: str | None = None, prerelease: str | None = None) -> None:
    if version.local is not None or version.is_devrelease:
        raise CheckError(f"{version} is a development or local version; it cannot be released")
    if version not in changelog_versions(changelog):
        raise CheckError(f"CHANGELOG.md has no section for {version}")
    if tag is not None:
        if not tag.startswith("v"):
            raise CheckError(f"release tag {tag!r} must start with 'v'")
        try:
            tagged = Version(tag[1:])
        except InvalidVersion as exc:
            raise CheckError(f"release tag {tag!r} is not a PEP 440 version") from exc
        if tagged != version:
            raise CheckError(f"release tag {tag} ({tagged}) does not match the package version {version}")
    if prerelease is not None:
        flagged = prerelease.strip().lower() == "true"
        if flagged != version.is_prerelease:
            kind = "a pre-release" if version.is_prerelease else "a final release"
            raise CheckError(f"{version} is {kind}, but the GitHub release has prerelease={prerelease}")


def _forbidden(path: str) -> str | None:
    for part in path.split("/"):
        for pattern in FORBIDDEN_PATHS:
            if fnmatch.fnmatchcase(part, pattern):
                return pattern
    return None


def _check_members(kind: str, members: dict[str, bytes]) -> None:
    for path, data in members.items():
        pattern = _forbidden(path)
        if pattern:
            raise CheckError(f"{kind}: {path} must not be distributed (matches {pattern!r})")
        if SECRET_PATTERNS.search(data):
            raise CheckError(f"{kind}: {path} contains credential-like content")


def _package_files(members: dict[str, bytes], prefix: str = "") -> dict[str, bytes]:
    """Members below the package directory, keyed by their path relative to it."""
    start = f"{prefix}{PACKAGE}/"
    return {path[len(start) :]: data for path, data in members.items() if path.startswith(start)}


def _check_required(kind: str, files: dict[str, bytes]) -> None:
    for pattern in REQUIRED:
        if not any(fnmatch.fnmatchcase(path, pattern) for path in files):
            raise CheckError(f"{kind}: no file matches {PACKAGE}/{pattern}")
    with io.BytesIO(files["locale/tr/LC_MESSAGES/django.mo"]) as handle:
        messages = len(gettext.GNUTranslations(handle)._catalog)  # type: ignore[attr-defined]
    if messages < MIN_TRANSLATIONS:
        raise CheckError(f"{kind}: the Turkish catalog has only {messages} messages")


def read_wheel(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {info.filename: archive.read(info) for info in archive.infolist() if not info.is_dir()}


def read_sdist(path: Path) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    with tarfile.open(path) as archive:
        for member in archive.getmembers():
            if member.issym() or member.islnk():
                raise CheckError(f"sdist: {member.name} is a link")
            if member.isfile():
                data = archive.extractfile(member)
                if data is None:  # pragma: no cover - regular files always have data
                    raise CheckError(f"sdist: cannot read {member.name}")
                result[member.name] = data.read()
    return result


def _check_metadata(wheel_members: dict[str, bytes], dist_info: str, version: Version) -> None:
    metadata = Parser().parsestr(wheel_members[dist_info + "METADATA"].decode("utf-8"))
    expected = {
        "Name": PROJECT,
        "Version": str(version),
        "License-Expression": "Apache-2.0",
        "Requires-Python": ">=3.12",
    }
    for field, value in expected.items():
        if metadata.get(field) != value:
            raise CheckError(f"wheel METADATA {field}: {metadata.get(field)!r}, expected {value!r}")
    # Every built-in provider works after a plain "pip install netbox-dns-inventory": its libraries are regular
    # dependencies (no extra marker), and the former "windows" extra is not advertised any more.
    requirements = metadata.get_all("Requires-Dist") or []
    for library in CORE_DEPENDENCIES:
        found = [r for r in requirements if re.match(rf"{library}\b", r)]
        if not found or any("extra ==" in r for r in found):
            raise CheckError(f"wheel METADATA: {library} must be a regular dependency, found {found}")
    if "windows" in (metadata.get_all("Provides-Extra") or []):
        raise CheckError("wheel METADATA: the obsolete 'windows' extra is still advertised")
    for licence in ("LICENSE", "THIRD_PARTY_NOTICES"):
        if dist_info + "licenses/" + licence not in wheel_members:
            raise CheckError(f"wheel: {licence} is missing from the dist-info licenses")
    entry_points = wheel_members[dist_info + "entry_points.txt"].decode("utf-8")
    for provider in PROVIDERS:
        if not re.search(rf"^{provider} = {PACKAGE}\.providers\.", entry_points, flags=re.MULTILINE):
            raise CheckError(f"wheel: provider entry point {provider!r} is missing")


def check_package(wheel: Path, sdist: Path, version: Version) -> str:
    wheel_name, wheel_version, _, tags = parse_wheel_filename(wheel.name)
    sdist_name, sdist_version = parse_sdist_filename(sdist.name)
    for kind, name, found in (("wheel", wheel_name, wheel_version), ("sdist", sdist_name, sdist_version)):
        if name != canonicalize_name(PROJECT):
            raise CheckError(f"{kind}: project name {name!r}, expected {PROJECT!r}")
        if found != version:
            raise CheckError(f"{kind}: version {found}, expected {version}")
    if {str(tag) for tag in tags} != {"py3-none-any"}:
        raise CheckError(f"wheel: expected a pure py3-none-any wheel, got {sorted(map(str, tags))}")

    wheel_members = read_wheel(wheel)
    sdist_members = read_sdist(sdist)
    _check_members("wheel", wheel_members)
    _check_members("sdist", sdist_members)

    _check_metadata(wheel_members, f"{PACKAGE}-{wheel_version}.dist-info/", version)

    wheel_files = _package_files(wheel_members)
    sdist_root = f"{PACKAGE}-{sdist_version}/"
    if any(not path.startswith(sdist_root) for path in sdist_members):
        raise CheckError(f"sdist: every member must be below {sdist_root}")
    sdist_files = _package_files(sdist_members, sdist_root)
    _check_required("wheel", wheel_files)
    _check_required("sdist", sdist_files)
    if wheel_files.keys() != sdist_files.keys():
        only_wheel = sorted(wheel_files.keys() - sdist_files.keys())
        only_sdist = sorted(sdist_files.keys() - wheel_files.keys())
        raise CheckError(f"wheel and sdist package files differ: wheel only {only_wheel}, sdist only {only_sdist}")
    changed = sorted(path for path, data in wheel_files.items() if sdist_files[path] != data)
    if changed:
        raise CheckError(f"wheel and sdist package files have different content: {changed}")
    return f"{PROJECT} {version}: wheel and sdist verified ({len(wheel_files)} package files)"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    commands = parser.add_subparsers(dest="command", required=True)
    versions = commands.add_parser("versions", help="package version, changelog, tag and pre-release flag agree")
    versions.add_argument("--tag", help="release tag, for example v1.0.0-rc1")
    versions.add_argument("--prerelease", help="the GitHub release's prerelease flag (true/false)")
    commands.add_parser("version", help="print the package version")
    package = commands.add_parser("package", help="check the built wheel and sdist")
    package.add_argument("wheel", type=Path)
    package.add_argument("sdist", type=Path)
    args = parser.parse_args(argv)
    try:
        version = package_version()
        if args.command == "version":
            message = str(version)
        elif args.command == "versions":
            check_versions(
                version, (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), args.tag or None, args.prerelease or None
            )
            message = (
                f"{PROJECT} {version}: version, changelog" + (f" and tag {args.tag}" if args.tag else "") + " agree"
            )
        else:
            message = check_package(args.wheel, args.sdist, version)
    except CheckError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    sys.stdout.write(message + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
