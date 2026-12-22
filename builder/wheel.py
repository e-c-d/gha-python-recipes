from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import re
import zipfile
from pathlib import Path


def build_wheel(source: Path, name: str, version: str, output: Path) -> Path:
    if not source.is_dir():
        raise FileNotFoundError(f"wheel source directory does not exist: {source}")

    distribution = re.sub(r"[-_.]+", "_", name)
    if not re.fullmatch(r"[A-Za-z0-9_]+", distribution):
        raise ValueError(f"invalid distribution name: {name}")
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", version):
        raise ValueError(f"invalid version: {version}")

    package = distribution
    dist_info = f"{distribution}-{version}.dist-info"
    output.mkdir(parents=True, exist_ok=True)
    wheel_path = output / f"{distribution}-{version}-py3-none-win_amd64.whl"

    assets = [
        (f"{package}/{path.relative_to(source).as_posix()}", path.read_bytes())
        for path in sorted(source.rglob("*"))
        if path.is_file() and not path.is_symlink()
    ]
    if not assets:
        raise ValueError(f"wheel source directory contains no files: {source}")

    files = [(f"{package}/__init__.py", b""), *assets]
    files.extend(
        (
            (
                f"{dist_info}/METADATA",
                (
                    "Metadata-Version: 2.1\n"
                    f"Name: {name}\n"
                    f"Version: {version}\n"
                    "Summary: Binary artifacts\n"
                ).encode(),
            ),
            (
                f"{dist_info}/WHEEL",
                b"Wheel-Version: 1.0\n"
                b"Generator: builder.wheel\n"
                b"Root-Is-Purelib: false\n"
                b"Tag: py3-none-win_amd64\n",
            ),
        )
    )

    record = io.StringIO(newline="")
    writer = csv.writer(record, lineterminator="\n")
    for path, content in files:
        digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
        writer.writerow((path, f"sha256={digest}", len(content)))
    writer.writerow((f"{dist_info}/RECORD", "", ""))
    files.append((f"{dist_info}/RECORD", record.getvalue().encode()))

    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as wheel:
        for path, content in files:
            wheel.writestr(path, content)

    return wheel_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Package binary build outputs as a Windows wheel.")
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(build_wheel(args.source, args.name, args.version, args.output))


if __name__ == "__main__":
    main()
