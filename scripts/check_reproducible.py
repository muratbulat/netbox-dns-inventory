"""Build the distribution twice and fail unless the results are equivalent.

The wheel must be byte-identical. The sdist is compared by its member names and contents, because setuptools writes
the modification times of the working tree and the current time into the tar and gzip headers. Set
``SOURCE_DATE_EPOCH`` (the Makefile does) to fix the timestamps inside the wheel.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def build(outdir: Path) -> None:
    subprocess.run(  # noqa: S603 - fixed arguments, no shell
        [sys.executable, "-m", "build", "--outdir", str(outdir)],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sdist_content(path: Path) -> dict[str, str]:
    """Member name to content digest; directories and archive metadata are ignored."""
    result: dict[str, str] = {}
    with tarfile.open(path) as archive:
        for member in archive.getmembers():
            if member.isfile():
                data = archive.extractfile(member)
                assert data is not None  # noqa: S101 - regular files always have data
                result[member.name] = hashlib.sha256(data.read()).hexdigest()
    return result


def main() -> int:
    os.environ.setdefault("SOURCE_DATE_EPOCH", "315532800")
    with tempfile.TemporaryDirectory() as tmp:
        first, second = Path(tmp) / "one", Path(tmp) / "two"
        build(first)
        build(second)
        wheel_a, wheel_b = next(first.glob("*.whl")), next(second.glob("*.whl"))
        sdist_a, sdist_b = next(first.glob("*.tar.gz")), next(second.glob("*.tar.gz"))
        ok = True
        if sha256(wheel_a) != sha256(wheel_b):
            sys.stdout.write(f"wheel differs: {wheel_a.name}\n")
            ok = False
        if sdist_content(sdist_a) != sdist_content(sdist_b):
            sys.stdout.write(f"sdist content differs: {sdist_a.name}\n")
            ok = False
        if ok:
            sys.stdout.write(f"reproducible: {wheel_a.name} sha256={sha256(wheel_a)} (sdist content identical)\n")
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
