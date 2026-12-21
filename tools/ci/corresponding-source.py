#!/usr/bin/env python3
"""Collect corresponding source for GPL/LGPL engines in the scanner image.

--offline writes the source offer from deploy/corresponding-source.json and
does not download anything. A real release also downloads the archives and
the Ubuntu source packages that match the versions inside the scanner image.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import urllib.request

OFFER_YEARS = 3


def die(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, dest: pathlib.Path, expected: str | None) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=120) as response, dest.open("wb") as handle:
        shutil.copyfileobj(response, handle)
    actual = sha256_file(dest)
    if expected and actual != expected:
        die(f"SHA-256 mismatch for {dest.name}: {actual} != {expected}")
    print(f"Downloaded {dest.name} ({actual})")


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(command), file=sys.stderr)
    return subprocess.run(command, check=True, text=True, **kwargs)


def image_package_version(image: str, package: str) -> str | None:
    result = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            "0",
            "--entrypoint",
            "dpkg-query",
            image,
            "-W",
            "-f",
            "${Version}",
            package,
        ],
        check=False,
        text=True,
        capture_output=True,
    )
    version = result.stdout.strip()
    if result.returncode != 0 or not version:
        return None
    return version


def collect_ubuntu_source(source_package: str, version: str, dest_dir: pathlib.Path) -> pathlib.Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        script = f"""
set -euo pipefail
sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources
apt-get update -qq
apt-get install -y -qq dpkg-dev >/dev/null
mkdir -p /tmp/src
cd /tmp/src
apt-get source --download-only "{source_package}={version}"
tar -czf "/out/{source_package}-source.tar.gz" .
"""
        run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{work}:/out",
                "ubuntu:24.04",
                "bash",
                "-lc",
                script,
            ]
        )
        archive = work / f"{source_package}-source.tar.gz"
        if not archive.is_file():
            die(f"Ubuntu source archive for {source_package} was not produced")
        target = dest_dir / archive.name
        shutil.copy2(archive, target)
        return target


def write_offer(
    path: pathlib.Path,
    version: str,
    scanner_ref: str,
    rows: list[dict[str, str]],
) -> None:
    lines = [
        f"# Corresponding source for mrSecScan {version}",
        "",
        "The scanner images redistribute the engines below under their own licences,",
        "unmodified, and run them as separate processes. This release publishes the",
        "corresponding source next to the images.",
        "",
        f"Scanner images: `{scanner_ref}`" if scanner_ref else "Scanner images: (not published yet)",
        "",
        "| Component | Licence | Version | Source archive |",
        "|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f"| {row['name']} | {row['licence']} | {row['version']} | `{row['archive']}` |"
        )
    lines += [
        "",
        "## Written offer",
        "",
        "The archives listed above are the corresponding source for the GPL and LGPL",
        "binaries in this release of the scanner images. They are available from the",
        "same GitHub Release as the images, at no extra charge.",
        "",
        f"If an archive is missing, mrSecScan will provide the corresponding source",
        f"for at least {OFFER_YEARS} years after this release. Open a request on",
        "https://github.com/mrichgml/mrSecScan (or the private vulnerability-reporting",
        "channel if the request itself is sensitive) and name the release tag and",
        "component.",
        "",
        "Ubuntu source packages include the distribution patches and the `debian/`",
        "rules used to build the binaries in the image. Maven `-sources` jars and the",
        "Opengrep tag archive are the upstream corresponding source for those engines.",
        "",
        "clang-tidy, PMD, OSV-Scanner, the .NET SDK, Clippy and FSharpLint are not",
        "GPL or LGPL. Their licences are listed in `docs/deployment.md`.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--scanner-image", default="", help="All-in-one scanner image, kept for compatibility")
    parser.add_argument(
        "--inspect-image",
        action="append",
        default=[],
        help="Scanner image to inspect for Ubuntu package versions. Repeat for each published scanner image.",
    )
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()

    root = pathlib.Path(args.repo_root)
    manifest = json.loads((root / "deploy/corresponding-source.json").read_text(encoding="utf-8"))
    out = pathlib.Path(args.out)
    sources = out / "corresponding-source"
    sources.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, str]] = []
    checksums: list[str] = []
    inspect_images = list(args.inspect_image)
    if args.scanner_image and args.scanner_image not in inspect_images:
        inspect_images.append(args.scanner_image)
    scanner_ref = ", ".join(inspect_images)

    for component in manifest["components"]:
        name = component["name"]
        licence = component["licence"]
        kind = component["kind"]
        if kind == "archive":
            filename = component["filename"]
            version = component["version"]
            target = sources / filename
            if not args.offline:
                download(component["url"], target, component["sha256"])
                checksums.append(f"{sha256_file(target)}  corresponding-source/{filename}")
            rows.append(
                {
                    "name": name,
                    "licence": licence,
                    "version": version,
                    "archive": f"corresponding-source/{filename}",
                }
            )
        elif kind == "ubuntu-source":
            package = component["binaryPackage"]
            source_package = component["sourcePackage"]
            if args.offline:
                rows.append(
                    {
                        "name": name,
                        "licence": licence,
                        "version": "(from the scanner image at release time)",
                        "archive": f"corresponding-source/{source_package}-source.tar.gz",
                    }
                )
            else:
                if not inspect_images:
                    die("--scanner-image or --inspect-image is required unless --offline is set")
                versions: dict[str, str] = {}
                for image in inspect_images:
                    version = image_package_version(image, package)
                    if version:
                        versions[version] = image
                if not versions:
                    die(f"{package} is not installed in any inspected scanner image")
                for version in versions:
                    archive = collect_ubuntu_source(source_package, version, sources)
                    # collect_ubuntu_source always writes <package>-source.tar.gz, so rename
                    # before the next version overwrites it. A single version keeps that name.
                    if len(versions) > 1:
                        safe = version.replace(":", "_").replace("/", "_")
                        renamed = sources / f"{source_package}-{safe}-source.tar.gz"
                        archive.replace(renamed)
                        archive = renamed
                    archive_name = f"corresponding-source/{archive.name}"
                    checksums.append(f"{sha256_file(archive)}  {archive_name}")
                    rows.append(
                        {
                            "name": name,
                            "licence": licence,
                            "version": version,
                            "archive": archive_name,
                        }
                    )
        else:
            die(f"Unknown corresponding-source kind {kind!r} for {name}")

    write_offer(out / "SOURCE-OFFER.md", args.version, scanner_ref, rows)
    if checksums:
        (out / "CORRESPONDING-SOURCE.SHA256").write_text("\n".join(checksums) + "\n", encoding="utf-8")
    print(f"Wrote source offer to {out / 'SOURCE-OFFER.md'}")


if __name__ == "__main__":
    main()
