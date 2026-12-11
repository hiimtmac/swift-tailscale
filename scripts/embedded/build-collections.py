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


def array(manifest, name):
    """The uncommented entries of one top-level `[SwiftSetting]` array."""
    match = re.search(rf"^(?:let|var) {name}: \[SwiftSetting\] = \[\n(.*?)^\]", manifest, re.M | re.S)
    if not match:
        raise ValueError(f"Collections manifest has no {name} array")
    lines = (line.split("//", 1)[0].strip() for line in match.group(1).splitlines())
    return [line.rstrip(",") for line in lines if line]


def collections_flags(manifest):
    """swiftc flags for Collections' own `defines` and `extraSettings`, so a new
    release builds with its own settings and an unknown setting kind fails."""
    flags = []
    for entry in array(manifest, "defines") + array(manifest, "extraSettings"):
        if entry == ".strictMemorySafety()":
            flags.append("-strict-memory-safety")
        elif match := re.fullmatch(r'\.define\("(\w+)"\)', entry):
            flags.append(f"-D{match[1]}")
        elif match := re.fullmatch(r'\.enable(Upcoming|Experimental)Feature\("([^"]+)"\)', entry):
            flags += [f"-enable-{match[1].lower()}-feature", match[2]]
        else:
            raise ValueError(f"Unsupported Collections setting: {entry}")
    return flags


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
    revision = subprocess.check_output(
        ["git", "-C", str(CHECKOUT), "rev-parse", "HEAD"], text=True).strip()
    assert revision == pin["revision"], "Collections checkout differs from Package.resolved"
    manifest = (CHECKOUT / "Package.swift").read_text()
    availability = re.findall(r'"(SwiftStdlib [^"]+)":\s*"([^"]+)"', manifest)
    assert availability, "Missing upstream availability macros"
    settings = collections_flags(manifest)
    output.mkdir(parents=True, exist_ok=True)
    for module in ["InternalCollectionsUtilities", "BitCollections"]:
        command = [
            "swiftc", "-swift-version", "6", *settings, "-wmo", "-O", "-parse-as-library",
            "-package-name", "swift_collections", "-target", triple, "-I", str(output),
        ]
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
