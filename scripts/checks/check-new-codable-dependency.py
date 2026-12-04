#!/usr/bin/env python3
"""Verify the reviewed external New Codable graph without changing resolution.

The provider is hiimtmac/swift-new-codable, a version-tagged package of Apple's
experimental/new-codable branch. The root requires the reviewed release with
.upToNextMinor(from:), and Package.resolved must pin exactly the reviewed release,
commit and dependencies; this independent record makes unintended updates fail
root validation even when SwiftPM considers the new resolution valid. Separate
consumers may select compatible releases; their actual checkouts must match
their own lockfile.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def verify(root, checkout_root, package_path=None):
    metadata = json.loads((root / "Validation/References/Dependencies/new-codable.json").read_text())
    if metadata["dependencies"]["swift-new-codable"]["state"] != {
            "revision": metadata["revision"], "version": metadata["version"]}:
        raise ValueError("Provider metadata must select the reviewed release and revision")
    pins = {pin["identity"]: pin for pin in json.loads((root / "Package.resolved").read_text())["pins"]}
    selected_pins = pins if package_path is None or package_path == root else {
        pin["identity"]: pin for pin in json.loads((package_path / "Package.resolved").read_text())["pins"]
    }
    manifest = (root / "Package.swift").read_text()
    declaration = (r'\.package\(\s*url:\s*"' + re.escape(metadata["repository"])
                   + r'(?:\.git)?",\s*\.upToNextMinor\(\s*from:\s*"' + re.escape(metadata["version"]) + r'"\s*\)\s*\)')
    if not re.search(declaration, manifest):
        raise ValueError("Package.swift must require the reviewed provider release with .upToNextMinor(from:)")
    if 'package: "NewCodable"' in manifest or '.package(path: "Vendor/NewCodable")' in manifest:
        raise ValueError("The root still selects the local New Codable provider")
    for identity, expected in metadata["dependencies"].items():
        pin = pins.get(identity)
        if pin is None or pin["state"] != expected["state"]:
            raise ValueError(f"Unreviewed dependency selection: {identity}")
        if pin["location"].removesuffix(".git") != expected["location"].removesuffix(".git"):
            raise ValueError(f"Unreviewed dependency origin: {identity}")
        selected = selected_pins.get(identity)
        if selected is None:
            raise ValueError(f"Missing consumer dependency: {identity}")
        if selected["location"].removesuffix(".git") != expected["location"].removesuffix(".git"):
            raise ValueError(f"Unreviewed consumer dependency origin: {identity}")
        # A separate consumer may resolve a different compatible release through
        # SwiftPM's ranges. Revision/branch providers retain their exact gates.
        if "version" in expected["state"]:
            if "version" not in selected["state"]:
                raise ValueError(f"Consumer dependency must select a release: {identity}")
        elif selected["state"] != expected["state"]:
            raise ValueError(f"Unreviewed consumer dependency selection: {identity}")
        checkout = checkout_root / identity
        if checkout.exists():
            head = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip()
            if head != selected["state"]["revision"]:
                raise ValueError(f"Wrong checkout revision: {identity}")
            changes = subprocess.check_output(["git", "-C", str(checkout), "status", "--porcelain", "--untracked-files=all", "--", "Package.swift", "Sources", "Tests", "LICENSE.md", "LICENSE.txt"], text=True)
            if changes:
                raise ValueError(f"Patched external checkout: {identity}")
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout-root", type=Path, default=ROOT / ".build/checkouts")
    parser.add_argument("--package-path", type=Path, default=ROOT,
                        help="Verify checkouts against this consumer's lockfile; root reviewed pins remain checked")
    args = parser.parse_args()
    try:
        metadata = verify(ROOT, args.checkout_root, args.package_path.resolve())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"New Codable dependency verification failed: {error}", file=sys.stderr)
        return 1
    print(f"Verified external New Codable {metadata['version']} ({metadata['revision']}), root reviewed pins and selected consumer checkouts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
