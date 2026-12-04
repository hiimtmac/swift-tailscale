#!/usr/bin/env python3
"""Fetch the development-only tailscale-rs reference at its reviewed pin.

The reference is an ordinary, untracked clone at `tailscale-rs/`, not a
submodule: SwiftPM clones dependency submodules, so a submodule would make every
package consumer download the Rust sources. Production Swift never reads it.

The pin is `revision` in Benchmarks/RustReference/upstream.json. `--revision`
fetches another reviewed current/historical revision's objects without moving
the checkout. The script never moves a checkout with local changes, and never
follows a branch.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
PIN = ROOT / "Benchmarks/RustReference/upstream.json"
SOURCE = ROOT / "tailscale-rs"


def git(*args, check=True):
    return subprocess.run(["git", "-C", str(SOURCE), *args], check=check, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def has_commit(revision):
    return git("cat-file", "-e", revision + "^{commit}", check=False).returncode == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--revision", action="append", default=[],
                        help="Also fetch this reviewed revision's objects (repeatable)")
    parser.add_argument("--all-reviewed", action="store_true",
                        help="Fetch every reviewed historical revision too")
    args = parser.parse_args()

    pins = json.loads(PIN.read_text())
    pinned = pins["revision"]
    reviewed = {pinned, pins["previous_revision"], *pins.get("historical_revisions", [])}
    wanted = [pinned, *args.revision, *(sorted(reviewed - {pinned}) if args.all_reviewed else [])]
    for revision in wanted:
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            sys.exit(f"Revision must be a full lowercase commit SHA: {revision}")
        if revision not in reviewed:
            sys.exit(f"{revision} is not in the reviewed inventory ({PIN.relative_to(ROOT)}).")

    if not SOURCE.exists():
        subprocess.run(["git", "init", "--quiet", str(SOURCE)], check=True)
        git("remote", "add", "origin", pins["repository"])
    elif git("rev-parse", "--show-toplevel", check=False).stdout.strip() != str(SOURCE):
        sys.exit(f"{SOURCE} exists but is not its own Git checkout; move it aside and retry.")

    for revision in dict.fromkeys(wanted):
        if not has_commit(revision):
            print(f"Fetching tailscale-rs {revision}", file=sys.stderr)
            subprocess.run(["git", "-C", str(SOURCE), "fetch", "--quiet", "--no-tags",
                            pins["repository"], revision], check=True)

    head = git("rev-parse", "HEAD", check=False).stdout.strip()
    if head != pinned:
        if head and git("status", "--porcelain", "--untracked-files=all").stdout:
            sys.exit(f"{SOURCE} has local changes at {head}; preserve or remove them, then retry.")
        git("checkout", "--quiet", "--detach", pinned)
    print(f"tailscale-rs at {pinned}")


if __name__ == "__main__":
    main()
