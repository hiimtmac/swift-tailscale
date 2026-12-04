#!/usr/bin/env python3
"""Build the pinned BitCollections dependency for the ordinary Wasm filter check.

External modules retain their reviewed upstream language/features/safety settings.
Project modules are compiled separately with the check scripts' stricter settings.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
CHECKOUT = ROOT / ".build/checkouts/swift-collections"
# Collections 1.7.6's `_settings`: it dropped AddressableParameters and
# AddressableTypes, which 1.7.5 enabled (reviewed 2026-11-22).
FEATURES = [
    "BuiltinModule", "Lifetimes", "InoutLifetimeDependence", "SuppressedAssociatedTypesWithDefaults",
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("triple")
    parser.add_argument("destination")
    parser.add_argument("--swift-wasm-sdk", type=Path, required=True)
    args = parser.parse_args()
    triple = args.triple
    output = Path(args.destination).resolve()
    pins = json.loads((ROOT / "Package.resolved").read_text())["pins"]
    pin = next(p for p in pins if p["identity"] == "swift-collections")["state"]
    assert pin["version"] == "1.7.6", "Review Wasm compiler settings for the new Collections pin"
    revision = subprocess.check_output(
        ["git", "-C", str(CHECKOUT), "rev-parse", "HEAD"], text=True).strip()
    assert revision == pin["revision"], "Collections checkout differs from Package.resolved"
    subprocess.run(["git", "-C", str(CHECKOUT), "diff", "--quiet", "HEAD"], check=True)
    manifest = (CHECKOUT / "Package.swift").read_text()
    availability = re.findall(r'"(SwiftStdlib [^"]+)":\s*"([^"]+)"', manifest)
    assert availability, "Missing upstream availability macros"
    output.mkdir(parents=True, exist_ok=True)
    for module in ["InternalCollectionsUtilities", "BitCollections"]:
        command = [
            "swiftc", "-swift-version", "6", "-strict-memory-safety",
            "-enable-upcoming-feature", "MemberImportVisibility",
            "-DCOLLECTIONS_RANDOMIZED_TESTING", "-wmo", "-O", "-parse-as-library",
            "-package-name", "swift_collections", "-target", triple, "-I", str(output),
        ]
        for feature in FEATURES:
            command += ["-enable-experimental-feature", feature]
        sdk = args.swift_wasm_sdk.resolve()
        command += [
            "-sdk", str(sdk / "WASI.sdk"),
            "-resource-dir", str(sdk / "swift.xctoolchain/usr/lib/swift_static"),
            "-static-stdlib",
        ]
        for name, value in availability:
            command += ["-enable-experimental-feature", f"AvailabilityMacro={name}: {value}"]
        command += [
            "-module-name", module, "-emit-module", "-emit-module-path",
            str(output / (module + ".swiftmodule")), "-c",
        ]
        command += sorted(str(p) for p in (CHECKOUT / "Sources" / module).rglob("*.swift"))
        command += ["-o", str(output / (module + ".o"))]
        print(f"Compiling pinned {module} for {triple}", flush=True)
        subprocess.run(command, check=True, cwd=ROOT)


if __name__ == "__main__":
    main()
