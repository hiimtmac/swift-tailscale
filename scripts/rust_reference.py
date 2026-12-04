#!/usr/bin/env python3
"""Prepare the exact standalone Rust reference without changing the tailscale-rs checkout.

Uses local Git objects only. Fetch the recorded SHA into tailscale-rs explicitly
if it is missing. Never refresh a branch, alter an existing checkout, or resolve
registry dependencies here. Swift package builds do not call this script.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import build_jobs

ROOT = Path(__file__).resolve().parent.parent
PIN = ROOT / "Benchmarks/RustReference/upstream.json"
CHECKOUT = ROOT / ".build/rust-reference"
# Serial, optimized and without LTO, matching the standalone consumers below.
RELEASE_ENVIRONMENT = {**build_jobs.cargo_environment(), "CARGO_PROFILE_RELEASE_OPT_LEVEL": "3",
                       "CARGO_PROFILE_RELEASE_LTO": "false"}


def git(directory, *args):
    return subprocess.check_output(
        ["git", "-C", str(directory), *args], text=True
    ).strip()


def prepare_reference(revision=None):
    pins = json.loads(PIN.read_text())
    revision = revision or pins["revision"]
    reviewed = {pins["revision"], pins["previous_revision"], *pins.get("historical_revisions", [])}
    if revision not in reviewed:
        sys.exit("Reference revision is not in the reviewed current/historical inventory.")
    checkout = CHECKOUT if revision == pins["revision"] else CHECKOUT.with_name("rust-reference-" + revision)
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        sys.exit("Reference pin must be a full lowercase commit SHA.")
    if not checkout.exists():
        source = ROOT / "tailscale-rs"
        try:
            git(source, "cat-file", "-e", revision + "^{commit}")
        except subprocess.CalledProcessError:
            sys.exit(
                f"Missing reference objects. Run python3 scripts/references/fetch-tailscale-rs.py "
                f"--revision {revision} and retry."
            )
        checkout.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "clone", "--no-checkout", "--no-hardlinks", str(source), str(checkout)],
            check=True,
        )
        git(checkout, "checkout", "--detach", revision)
    if git(checkout, "rev-parse", "--show-toplevel") != str(checkout):
        sys.exit(f"Reference is not an independent checkout: {checkout}")
    if git(checkout, "rev-parse", "HEAD") != revision:
        sys.exit(f"Reference revision mismatch at {checkout}; inspect it before recreating it.")
    if git(checkout, "status", "--porcelain", "--untracked-files=all"):
        sys.exit(f"Reference has local changes at {checkout}; preserve/review them before retrying.")
    return checkout


def prepare_reference_revision(revision=None):
    """Prepare the reference and return its commit, for generated provenance headers."""
    return git(prepare_reference(revision), "rev-parse", "HEAD")


def crate_artifacts(checkout, package, *, features=None, environment=RELEASE_ENVIRONMENT, log=None):
    """Build one reference package offline and return its rlibs by crate name.

    The pinned manifest and lockfile are used unchanged. `log` keeps Cargo's
    JSON messages, even when the build fails.
    """
    command = ["cargo", "build", *build_jobs.cargo_flag(), "--offline", "--locked", "--release",
               "--manifest-path", str(Path(checkout) / "Cargo.toml"), "-p", package,
               *(["--features", features] if features else []), "--message-format=json"]
    result = subprocess.run(command, env={**os.environ, **environment}, text=True, stdout=subprocess.PIPE)
    if log:
        Path(log).write_text(result.stdout)
    result.check_returncode()
    artifacts = {}
    for line in result.stdout.splitlines():
        message = json.loads(line)
        if message.get("reason") == "compiler-artifact":
            for filename in message["filenames"]:
                if filename.endswith(".rlib"):
                    artifacts[message["target"]["name"]] = filename
    return artifacts


def build_standalone(checkout, artifacts, source, output, crates, *, flags=("-C", "opt-level=3"), clippy=True):
    """Compile one standalone consumer against the reference rlibs, then lint it with Clippy.

    Relative sources resolve from the repository root, as recorded in binaries.
    """
    command = ["rustc", "--edition=2024", *flags, "-F", "unsafe-code",
               "-L", f"dependency={Path(checkout) / 'target/release/deps'}", str(source), "-o", str(output)]
    for crate in crates:
        command += ["--extern", f"{crate}={artifacts[crate]}"]
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(command, cwd=ROOT, check=True)
    if clippy:
        subprocess.run(["clippy-driver", *command[1:], "-D", "warnings"], cwd=ROOT, check=True)


if __name__ == "__main__":
    prepare_reference()
