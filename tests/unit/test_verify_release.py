"""Tests of scripts/verify_release.py (release version and distribution checks)."""

from __future__ import annotations

import io
import re
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest
from packaging.version import Version

from scripts import verify_release as vr

VERSION = Version("1.0.0rc1")
CHANGELOG = "# Changelog\n\n## [Unreleased]\n\n## [1.0.0-rc1] - 2026-12-09\n\n## [0.1.0] - 2026-11-01\n"


def mo_file(count: int) -> bytes:
    """A minimal GNU .mo catalog with ``count`` messages (and the empty header entry)."""
    pairs = [(b"", b"Content-Type: text/plain; charset=UTF-8\n")]
    pairs += [(f"message {i}".encode(), f"ileti {i}".encode()) for i in range(count)]
    pairs.sort()
    n = len(pairs)
    header = 28
    originals_at, translations_at = header, header + 8 * n
    data_at = translations_at + 8 * n
    tables, blob = [b"", b""], b""
    for index in (0, 1):
        for pair in pairs:
            text = pair[index]
            tables[index] += struct.pack("<II", len(text), data_at + len(blob))
            blob += text + b"\0"
    return struct.pack("<7I", 0x950412DE, 0, n, originals_at, translations_at, 0, 0) + tables[0] + tables[1] + blob


def package_files(messages: int = 150) -> dict[str, bytes]:
    return {
        "__init__.py": b'__version__ = "1.0.0rc1"\n',
        "migrations/0001_initial.py": b"",
        "templates/netbox_dns_inventory/record.html": b"<div></div>",
        "static/netbox_dns_inventory/topology.js": b"",
        "locale/tr/LC_MESSAGES/django.po": b'msgid ""\nmsgstr ""\n',
        "locale/tr/LC_MESSAGES/django.mo": mo_file(messages),
        "providers/schemas/plugin-json-v1.schema.json": b"{}",
    }


METADATA = (
    "Metadata-Version: 2.4\nName: netbox-dns-inventory\nVersion: 1.0.0rc1\nLicense-Expression: Apache-2.0\n"
    "Requires-Python: >=3.12\nRequires-Dist: dnspython[idna]<3,>=2.9\nRequires-Dist: pypsrp<0.10,>=0.9.1\n"
    "Provides-Extra: dev\n\nReadme\n"
)
ENTRY_POINTS = (
    "[netbox_dns_inventory.providers]\naxfr = netbox_dns_inventory.providers.axfr:AxfrProvider\n"
    "file_import = netbox_dns_inventory.providers.file_import:FileImportProvider\n"
    "windows_dns = netbox_dns_inventory.providers.windows_dns:WindowsDnsProvider\n"
)


def write_wheel(directory: Path, files: dict[str, bytes], extra: dict[str, bytes] | None = None, **meta: str) -> Path:
    dist_info = "netbox_dns_inventory-1.0.0rc1.dist-info/"
    members = {f"netbox_dns_inventory/{path}": data for path, data in files.items()}
    members[dist_info + "METADATA"] = meta.get("metadata", METADATA).encode()
    members[dist_info + "entry_points.txt"] = meta.get("entry_points", ENTRY_POINTS).encode()
    members[dist_info + "licenses/LICENSE"] = b"Apache"
    members[dist_info + "licenses/THIRD_PARTY_NOTICES"] = b"notices"
    members.update(extra or {})
    path = directory / meta.get("name", "netbox_dns_inventory-1.0.0rc1-py3-none-any.whl")
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


def write_sdist(directory: Path, files: dict[str, bytes], extra: dict[str, bytes] | None = None) -> Path:
    root = "netbox_dns_inventory-1.0.0rc1/"
    members = {f"{root}netbox_dns_inventory/{path}": data for path, data in files.items()}
    members[root + "PKG-INFO"] = METADATA.encode()
    members.update(extra or {})
    path = directory / "netbox_dns_inventory-1.0.0rc1.tar.gz"
    with tarfile.open(path, "w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


# --- versions -----------------------------------------------------------------------------------------------------


def test_package_version_reads_the_repository() -> None:
    assert vr.package_version() == Version(vr.package_version().public)


def test_changelog_versions_skip_unreleased() -> None:
    assert vr.changelog_versions(CHANGELOG) == [Version("1.0.0rc1"), Version("0.1.0")]


@pytest.mark.parametrize("tag", ["v1.0.0-rc1", "v1.0.0rc1", "v1.0.0.rc1"])
def test_tag_matches_after_normalization(tag: str) -> None:
    vr.check_versions(VERSION, CHANGELOG, tag, "true")


def test_final_release_with_final_flag() -> None:
    vr.check_versions(Version("0.1.0"), CHANGELOG, "v0.1.0", "false")


def test_stable_release_event() -> None:
    """The v1.0.0 GitHub release (latest, not a pre-release) of package version 1.0.0."""
    changelog = "## [Unreleased]\n\n## [1.0.0] - 2026-12-09\n"
    vr.check_versions(Version("1.0.0"), changelog, "v1.0.0", "false")
    with pytest.raises(vr.CheckError, match="is a final release"):
        vr.check_versions(Version("1.0.0"), changelog, "v1.0.0", "true")
    with pytest.raises(vr.CheckError, match="does not match"):
        vr.check_versions(Version("1.0.0"), changelog, "v1.0.0-rc1", "false")


@pytest.mark.parametrize(
    ("version", "tag", "prerelease", "message"),
    [
        (VERSION, "1.0.0-rc1", None, "must start with 'v'"),
        (VERSION, "v1.0.0", None, "does not match"),
        (VERSION, "vnext", None, "not a PEP 440 version"),
        (VERSION, "v1.0.0-rc1", "false", "is a pre-release"),
        (Version("0.1.0"), "v0.1.0", "true", "is a final release"),
        (Version("2.0.0"), None, None, "no section"),
        (Version("1.0.0rc1.dev1"), None, None, "development or local"),
        (Version("1.0.0rc1+local"), None, None, "development or local"),
    ],
)
def test_version_mismatches_fail(version: Version, tag: str | None, prerelease: str | None, message: str) -> None:
    with pytest.raises(vr.CheckError, match=message):
        vr.check_versions(version, CHANGELOG, tag, prerelease)


# --- package ------------------------------------------------------------------------------------------------------


def test_valid_distributions_pass(tmp_path: Path) -> None:
    files = package_files()
    result = vr.check_package(write_wheel(tmp_path, files), write_sdist(tmp_path, files), VERSION)
    assert "verified (7 package files)" in result


def test_wrong_version_fails(tmp_path: Path) -> None:
    files = package_files()
    with pytest.raises(vr.CheckError, match=r"expected 1\.0\.0$"):
        vr.check_package(write_wheel(tmp_path, files), write_sdist(tmp_path, files), Version("1.0.0"))


def test_platform_wheel_fails(tmp_path: Path) -> None:
    files = package_files()
    wheel = write_wheel(tmp_path, files, name="netbox_dns_inventory-1.0.0rc1-cp312-cp312-linux_x86_64.whl")
    with pytest.raises(vr.CheckError, match="py3-none-any"):
        vr.check_package(wheel, write_sdist(tmp_path, files), VERSION)


@pytest.mark.parametrize("missing", ["locale/tr/LC_MESSAGES/django.mo", "migrations/0001_initial.py"])
def test_missing_runtime_file_fails(tmp_path: Path, missing: str) -> None:
    files = package_files()
    del files[missing]
    with pytest.raises(vr.CheckError, match="no file matches"):
        vr.check_package(write_wheel(tmp_path, files), write_sdist(tmp_path, files), VERSION)


def test_nearly_empty_catalog_fails(tmp_path: Path) -> None:
    files = package_files(messages=3)
    with pytest.raises(vr.CheckError, match="only 4 messages"):
        vr.check_package(write_wheel(tmp_path, files), write_sdist(tmp_path, files), VERSION)


@pytest.mark.parametrize(
    "path", [".env", "netbox_dns_inventory/CLAUDE.md", ".claude/settings.json", "a/__pycache__/x.pyc", "k.pem"]
)
def test_forbidden_paths_fail(tmp_path: Path, path: str) -> None:
    files = package_files()
    with pytest.raises(vr.CheckError, match="must not be distributed"):
        vr.check_package(write_wheel(tmp_path, files, {path: b""}), write_sdist(tmp_path, files), VERSION)


def test_credential_content_fails(tmp_path: Path) -> None:
    files = package_files()
    files["conf.py"] = b"KEY = '-----BEGIN RSA " + b"PRIVATE KEY-----'\n"  # split: no key header in the source
    with pytest.raises(vr.CheckError, match="credential-like"):
        vr.check_package(write_wheel(tmp_path, files), write_sdist(tmp_path, files), VERSION)


def test_wheel_and_sdist_must_agree(tmp_path: Path) -> None:
    files = package_files()
    other = dict(files, **{"extra.py": b""})
    with pytest.raises(vr.CheckError, match=re.escape("sdist only ['extra.py']")):
        vr.check_package(write_wheel(tmp_path, files), write_sdist(tmp_path, other), VERSION)
    changed = dict(files, **{"__init__.py": b"changed"})
    with pytest.raises(vr.CheckError, match="different content"):
        vr.check_package(write_wheel(tmp_path, files), write_sdist(tmp_path, changed), VERSION)


def test_sdist_member_outside_root_fails(tmp_path: Path) -> None:
    files = package_files()
    with pytest.raises(vr.CheckError, match="must be below"):
        vr.check_package(write_wheel(tmp_path, files), write_sdist(tmp_path, files, {"stray.txt": b""}), VERSION)


@pytest.mark.parametrize(
    ("metadata", "entry_points", "message"),
    [
        (METADATA.replace("Apache-2.0", "MIT"), ENTRY_POINTS, "License-Expression"),
        (METADATA.replace("Requires-Dist: pypsrp<0.10,>=0.9.1\n", ""), ENTRY_POINTS, "pypsrp must be a regular"),
        (
            METADATA.replace("pypsrp<0.10,>=0.9.1", 'pypsrp<0.10,>=0.9.1; extra == "windows"'),
            ENTRY_POINTS,
            "pypsrp must be a regular",
        ),
        (METADATA.replace("Provides-Extra: dev", "Provides-Extra: windows"), ENTRY_POINTS, "obsolete 'windows' extra"),
        (METADATA, ENTRY_POINTS.replace("windows_dns =", "other ="), "'windows_dns'"),
    ],
)
def test_metadata_problems_fail(tmp_path: Path, metadata: str, entry_points: str, message: str) -> None:
    files = package_files()
    wheel = write_wheel(tmp_path, files, metadata=metadata, entry_points=entry_points)
    with pytest.raises(vr.CheckError, match=message):
        vr.check_package(wheel, write_sdist(tmp_path, files), VERSION)


def test_main_reports_errors(capsys: pytest.CaptureFixture[str]) -> None:
    assert vr.main(["versions"]) == 0
    assert "agree" in capsys.readouterr().out
    assert vr.main(["version"]) == 0
    assert capsys.readouterr().out.strip() == str(vr.package_version())
    assert vr.main(["versions", "--tag", "v0.0.1"]) == 1
    assert "does not match" in capsys.readouterr().err
